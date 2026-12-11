using System.Net;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Validation.Ports;
using Xunit.Sdk;

namespace TameMyCerts.Acme.Server.Tests.Harness;

/// <summary>
/// The guard that keeps every test's problem documents, and the errors of every Order,
/// Authorization and Challenge, free of what ADR 0086 keeps from a client trips on a leak, and lets
/// through what is meant to be said.
/// </summary>
public sealed class ProblemDisclosureGuardTests
{
    private const string ServerInternal = "urn:ietf:params:acme:error:serverInternal";

    private static readonly JsonSerializerOptions s_json = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    /// <summary>What only an exception, a database or a file system puts in words, one marker each.</summary>
    public static TheoryData<string> LeakMarkers =>
    [
        "Validation failed.\n   at TameMyCerts.Acme.Validation.HttpValidator.ValidateAsync(Challenge challenge)",
        "TimeoutException: the wait ended.",
        "Microsoft.Data.SqlClient refused the login.",
        "System.Net.Sockets gave up.",
        @"Could not write C:\ProgramData\TameMyCerts\acme.db.",
        "Could not read D:/data/acme.db.",
        @"Could not read \\fileserver\share\acme.db.",
        "Data Source=acme.db;Pooling=false",
        "server=sql01;Database=Acme",
    ];

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    private static Task<string> ReadAsync(AcmeServerHarness harness, string problemDetail, string type = ServerInternal) =>
        ReadBodyAsync(harness, JsonSerializer.Serialize(new { type, detail = problemDetail, status = 500 }, s_json), "application/problem+json");

    /// <summary>A Challenge that failed with this error, as the client reads it.</summary>
    private static Task<string> ReadChallengeAsync(AcmeServerHarness harness, string errorDetail) =>
        ReadBodyAsync(
            harness,
            JsonSerializer.Serialize(
                new
                {
                    type = "http-01",
                    url = "https://acme.example.test/acme/chall/0123456789abcdef0123456789abcdef",
                    status = "invalid",
                    token = "LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0",
                    error = new { type = "urn:ietf:params:acme:error:connection", detail = errorDetail },
                },
                s_json),
            "application/json");

    private static async Task<string> ReadBodyAsync(AcmeServerHarness harness, string body, string mediaType)
    {
        using ProblemDisclosureGuard guard = new(harness)
        {
            InnerHandler = new StubHandler(body, mediaType),
        };
        using HttpMessageInvoker invoker = new(guard);
        using HttpResponseMessage response = await invoker.SendAsync(
            new HttpRequestMessage(HttpMethod.Get, "https://acme.example.test/x"),
            TestContext.Current.CancellationToken);

        return await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task A_problem_document_naming_the_configuration_string_of_a_CA_fails_the_test()
    {
        using AcmeServerHarness harness = Harness();
        string detail = $"Certification Authority '{AcmeServerHarness.ConfigurationStringOf("CONTOSO-ISSUING-CA")}' refused.";

        await Assert.ThrowsAnyAsync<XunitException>(() => ReadAsync(harness, detail));
    }

    [Fact]
    public async Task A_problem_document_carrying_the_text_of_an_exception_a_fake_throws_fails_the_test()
    {
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.RevokeFailure = new InvalidOperationException("The RPC server is unavailable.");

        await Assert.ThrowsAnyAsync<XunitException>(() => ReadAsync(harness, "It failed: The RPC server is unavailable. Try later."));
    }

    [Fact]
    public async Task A_problem_carrying_the_text_of_an_exception_the_DNS_fake_threw_fails_the_test()
    {
        using AcmeServerHarness harness = Harness();
        await Assert.ThrowsAsync<DnsQueryException>(() => harness.DnsResolver.QueryServerAsync(
            IPAddress.Parse("192.0.2.53"),
            "_acme-challenge.www.example.test",
            DnsRecordType.Txt,
            TestContext.Current.CancellationToken));
        string thrown = Assert.Single(harness.DnsResolver.TextsNotToDisclose);

        await Assert.ThrowsAnyAsync<XunitException>(() => ReadAsync(harness, $"Looking up the record failed: {thrown}"));
        await Assert.ThrowsAnyAsync<XunitException>(() => ReadChallengeAsync(harness, $"Looking up the record failed: {thrown}"));
    }

    [Fact]
    public async Task A_problem_carrying_the_text_of_an_exception_the_HTTP_fake_throws_fails_the_test()
    {
        using AcmeServerHarness harness = Harness();
        harness.OutboundHttpProbe.Failures[new Uri("http://www.example.test/.well-known/acme-challenge/x")] =
            new HttpRequestException("No connection could be made to 198.51.100.99.");

        await Assert.ThrowsAnyAsync<XunitException>(() => ReadAsync(harness, "Fetching failed: No connection could be made to 198.51.100.99."));
        await Assert.ThrowsAnyAsync<XunitException>(() => ReadChallengeAsync(harness, "Fetching failed: No connection could be made to 198.51.100.99."));
    }

    [Fact]
    public async Task A_problem_carrying_the_text_of_the_exception_the_TLS_ALPN_fake_throws_fails_the_test()
    {
        using AcmeServerHarness harness = Harness();
        string refused = Assert.Single(FakeTlsAlpnProbe.TextsNotToDisclose);

        await Assert.ThrowsAnyAsync<XunitException>(() => ReadAsync(harness, $"The handshake failed: {refused}"));
        await Assert.ThrowsAnyAsync<XunitException>(() => ReadChallengeAsync(harness, $"The handshake failed: {refused}"));
    }

    [Theory]
    [MemberData(nameof(LeakMarkers))]
    public async Task A_problem_document_carrying_what_only_an_exception_says_fails_the_test(string detail)
    {
        using AcmeServerHarness harness = Harness();

        await Assert.ThrowsAnyAsync<XunitException>(() => ReadAsync(harness, detail));
    }

    [Theory]
    [MemberData(nameof(LeakMarkers))]
    public async Task A_Challenge_error_carrying_what_only_an_exception_says_fails_the_test(string detail)
    {
        using AcmeServerHarness harness = Harness();

        await Assert.ThrowsAnyAsync<XunitException>(() => ReadChallengeAsync(harness, detail));
    }

    [Fact]
    public async Task The_subproblems_of_an_Order_error_and_the_Challenge_errors_of_an_Authorization_are_looked_at()
    {
        using AcmeServerHarness harness = Harness();
        string order = JsonSerializer.Serialize(
            new
            {
                status = "invalid",
                identifiers = new[] { new { type = "dns", value = "www.example.test" } },
                error = new
                {
                    type = "urn:ietf:params:acme:error:compound",
                    detail = "Some identifiers were refused.",
                    subproblems = new[]
                    {
                        new
                        {
                            type = "urn:ietf:params:acme:error:rejectedIdentifier",
                            detail = @"Read from \\fileserver\share\policy.json.",
                            identifier = new { type = "dns", value = "www.example.test" },
                        },
                    },
                },
            },
            s_json);
        string authorization = JsonSerializer.Serialize(
            new
            {
                status = "invalid",
                challenges = new[]
                {
                    new { type = "dns-01", status = "invalid", error = new { type = "urn:ietf:params:acme:error:dns", detail = "System.Net.Sockets gave up." } },
                },
            },
            s_json);

        await Assert.ThrowsAnyAsync<XunitException>(() => ReadBodyAsync(harness, order, "application/json"));
        await Assert.ThrowsAnyAsync<XunitException>(() => ReadBodyAsync(harness, authorization, "application/json"));
    }

    [Fact]
    public async Task A_Challenge_error_in_fixed_words_and_a_resource_saying_template_outside_its_errors_pass()
    {
        // The guard reads a resource's errors, not what the client asked for: an Identifier may say "template".
        using AcmeServerHarness harness = Harness();
        string order = JsonSerializer.Serialize(
            new
            {
                status = "pending",
                identifiers = new[] { new { type = "dns", value = "template.example.test" } },
                finalize = "https://acme.example.test/acme/order/0123456789abcdef0123456789abcdef/finalize",
            },
            s_json);

        string challenge = await ReadChallengeAsync(
            harness,
            "Fetching http://www.example.test/.well-known/acme-challenge/x failed: the connection failed.");
        string read = await ReadBodyAsync(harness, order, "application/json");

        Assert.Contains("the connection failed.", challenge, StringComparison.Ordinal);
        Assert.Contains("template.example.test", read, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("JWS 'url' ('h://acme.example.test/acme/key-change') does not match the request URL.")]
    [InlineData("JWS 'url' ('htt s://acme.example.test/acme/order/0123456789abcdef0123456789abcdef/finalize') does not match the request URL.")]
    public async Task A_URL_with_a_one_letter_scheme_a_client_sent_and_a_problem_echoes_is_no_path_on_a_drive(string detail)
    {
        // A drive is a letter, a colon and one slash or backslash; a URL's scheme is followed by
        // two slashes, whatever its length (#1178). The drive paths among LeakMarkers still fail.
        using AcmeServerHarness harness = Harness();

        string body = await ReadAsync(harness, detail, type: "urn:ietf:params:acme:error:unauthorized");

        Assert.Contains("://acme.example.test/", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_problem_document_carrying_a_request_identifier_the_CA_handed_out_fails_the_test()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using System.Security.Cryptography.ECDsa key = CertificateSigningRequests.NewKey();
        await client.ObtainCertificateAsync(harness, key, TestContext.Current.CancellationToken, "www.example.test");
        int requestId = harness.CertificationAuthorityClient.RequestIdsHandedOut[0];

        await Assert.ThrowsAnyAsync<XunitException>(() => ReadAsync(harness, $"No longer held under request {requestId}."));
    }

    [Fact]
    public async Task The_name_of_the_CA_the_denial_it_gave_and_numbers_that_merely_resemble_an_identifier_pass()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using System.Security.Cryptography.ECDsa key = CertificateSigningRequests.NewKey();
        await client.ObtainCertificateAsync(harness, key, TestContext.Current.CancellationToken, "www.example.test");
        int requestId = harness.CertificationAuthorityClient.RequestIdsHandedOut[0];

        string body = await ReadAsync(
            harness,
            $"Certification Authority CONTOSO-ISSUING-CA denied the request: the subject is not allowed. Retry after 60 seconds, 1{requestId}2.");

        Assert.Contains("CONTOSO-ISSUING-CA denied", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_resource_identifier_that_happens_to_contain_a_request_identifier_passes()
    {
        // A resource identifier is random lowercase hex, so on some runs it holds a request
        // identifier's four digits. A refusal that echoes such a URL discloses nothing (#1020).
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using System.Security.Cryptography.ECDsa key = CertificateSigningRequests.NewKey();
        await client.ObtainCertificateAsync(harness, key, cancellationToken, "www.example.test");
        int requestId = harness.CertificationAuthorityClient.RequestIdsHandedOut[0];
        string orderId = $"c{requestId}e".PadRight(32, 'a');

        AcmeResponse refused = await client.PostAsync(
            AcmeTestClient.NewOrderUrl,
            "{}",
            cancellationToken,
            jws => jws.Url = $"{AcmeServerHarness.BaseUrl}/acme/order/{orderId}/finalize");

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Contains($"/acme/order/c{requestId}e", refused.Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_problem_document_saying_template_in_its_own_words_fails_the_test()
    {
        using AcmeServerHarness harness = Harness();

        await Assert.ThrowsAnyAsync<XunitException>(() => ReadAsync(harness, "No Certificate Template accepts this CSR."));
    }

    [Fact]
    public async Task The_words_of_the_CA_in_a_denial_may_say_template_but_our_own_around_them_may_not()
    {
        const string type = "https://docs.tamemycerts.com/acme-server/problems/certificationAuthorityDenied";
        using AcmeServerHarness harness = Harness();

        string body = await ReadAsync(
            harness,
            "The Certification Authority denied the request: The template is not allowed. Your PKI administrators find the reason in the ACME Server's Diagnostic Log.",
            type: type);

        Assert.Contains("The template is not allowed", body, StringComparison.Ordinal);
        await Assert.ThrowsAnyAsync<XunitException>(
            () => ReadAsync(harness, "The Certificate Template denied the request: Denied.", type: type));
    }

    [Fact]
    public async Task A_response_that_is_neither_a_problem_document_nor_a_resource_is_not_looked_at()
    {
        using AcmeServerHarness harness = Harness();

        string body = await ReadBodyAsync(harness, AcmeServerHarness.ConfigurationStringOf("CONTOSO-ISSUING-CA"), "text/plain");

        Assert.Contains("CONTOSO-ISSUING-CA", body, StringComparison.Ordinal);
    }

    private sealed class StubHandler(string body, string mediaType) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.InternalServerError)
            {
                Content = new StringContent(body, Encoding.UTF8, mediaType),
            });
    }
}
