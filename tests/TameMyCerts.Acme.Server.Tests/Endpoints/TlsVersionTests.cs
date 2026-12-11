using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Security.Authentication;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// ACME is served over TLS 1.2 or later only (RFC 8555 section 6.1 with RFC 7525, as RFC 8996 updates
/// it; ADR 0075): a request whose handshake negotiated SSL 2, SSL 3, TLS 1.0 or TLS 1.1 is refused
/// with 403 <c>tlsVersionUnsupported</c> on every endpoint, with no nonce. A request whose protocol is
/// not reported is served, and a request in clear is still <c>httpsRequired</c>.
/// </summary>
public sealed class TlsVersionTests
{
    private const string Refusal =
        """{"type":"https://docs.tamemycerts.com/acme-server/problems/tlsVersionUnsupported","detail":"The ACME Server is served over TLS 1.2 or later only (RFC 8555 section 6.1, RFC 8996). Connect with TLS 1.2 or TLS 1.3.","status":403}""";

    private const string Category = "Logging:LogLevel:TameMyCerts.Acme.Server.Middleware.TlsVersionMiddleware";

    // The members are obsolete because the protocols are; the tests name them to negotiate them.
#pragma warning disable CS0618, SYSLIB0039
    [SuppressMessage("Security", "CA5397:Do not use deprecated SslProtocols values", Justification = "Named here to be refused.")]
    private static readonly SslProtocols[] s_legacy = [SslProtocols.Ssl2, SslProtocols.Ssl3, SslProtocols.Tls, SslProtocols.Tls11];
#pragma warning restore CS0618, SYSLIB0039

    private static readonly (string Method, string Path)[] s_endpoints =
    [
        ("GET", "/acme/directory"),
        ("GET", "/acme/CONTOSO-ISSUING-CA/AcmeWebServer/directory"),
        ("GET", "/acme/new-nonce"),
        ("HEAD", "/acme/new-nonce"),
        ("POST", "/acme/new-account"),
        ("GET", "/"),
        ("GET", "/profiles/AcmeWebServer"),
        ("GET", "/health/live"),
        ("GET", "/health/ready"),
        ("GET", "/no-such-resource"),
    ];

    public static TheoryData<SslProtocols, string, string> LegacyProtocolOnEveryEndpoint()
    {
        TheoryData<SslProtocols, string, string> data = [];

        foreach (SslProtocols protocol in s_legacy)
        {
            foreach ((string method, string path) in s_endpoints)
            {
                data.Add(protocol, method, path);
            }
        }

        return data;
    }

    public static TheoryData<SslProtocols> LegacyProtocols() => [.. s_legacy];

    private static AcmeServerHarness Over(SslProtocols? protocol) =>
        new AcmeServerHarness { TlsProtocol = protocol }.WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    [Theory]
    [MemberData(nameof(LegacyProtocolOnEveryEndpoint))]
    public async Task Every_endpoint_refuses_a_request_over_a_version_below_TLS_1_2_with_403_and_no_nonce(
        SslProtocols protocol,
        string method,
        string path)
    {
        using AcmeServerHarness harness = Over(protocol);
        using HttpClient client = harness.CreateClient();

        HttpResponseMessage response = await client.SendAsync(
            new HttpRequestMessage(new HttpMethod(method), AcmeServerHarness.BaseUrl + path),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Null(response.Headers.Location);
        Assert.False(response.Headers.Contains("Replay-Nonce"));
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        Assert.True(response.Headers.Contains("Strict-Transport-Security"), "The refusal is an HTTPS response and carries HSTS like every other.");

        if (method is not "HEAD")
        {
            Assert.Equal(Refusal, await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        }
    }

    [Theory]
    [MemberData(nameof(LegacyProtocols))]
    public async Task A_signed_request_over_a_version_below_TLS_1_2_is_refused_before_it_is_read(SslProtocols protocol)
    {
        using AcmeServerHarness harness = Over(SslProtocols.Tls12);
        AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewOrderUrl,
            AcmeTestClient.OrderPayload(null, null, [("dns", "www.example.test")]),
            TestContext.Current.CancellationToken,
            _ => harness.TlsProtocol = protocol);

        Assert.Equal(HttpStatusCode.Forbidden, response.Response.StatusCode);
        Assert.False(response.Response.Headers.Contains("Replay-Nonce"));
        Assert.Equal(Refusal, response.Body);
    }

    [Theory]
    [InlineData(SslProtocols.Tls12)]
    [InlineData(SslProtocols.Tls13)]
    [InlineData(SslProtocols.None)]
    public async Task A_request_over_TLS_1_2_or_later_or_over_a_protocol_not_reported_is_served(SslProtocols protocol)
    {
        using AcmeServerHarness harness = Over(protocol);
        using HttpClient client = harness.CreateClient();

        HttpResponseMessage directory = await client.GetAsync("/acme/directory", TestContext.Current.CancellationToken);
        HttpResponseMessage nonce = await client.SendAsync(
            new HttpRequestMessage(HttpMethod.Head, "/acme/new-nonce"),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, directory.StatusCode);
        Assert.Equal(HttpStatusCode.OK, nonce.StatusCode);
        Assert.True(nonce.Headers.Contains("Replay-Nonce"));
    }

    [Fact]
    public async Task A_signed_request_over_TLS_1_3_is_served()
    {
        using AcmeServerHarness harness = Over(SslProtocols.Tls13);
        AcmeTestClient client = new(harness);

        AcmeResponse response = await client.RegisterAsync(TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, response.Response.StatusCode);
    }

    [Fact]
    public async Task A_request_with_no_TLS_handshake_to_report_is_served()
    {
        using AcmeServerHarness harness = Over(null);
        using HttpClient client = harness.CreateClient();

        HttpResponseMessage response = await client.GetAsync("/acme/directory", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task A_request_in_clear_is_still_refused_as_httpsRequired()
    {
        using AcmeServerHarness harness = Over(null);
        harness.RequestScheme = Uri.UriSchemeHttp;
        using HttpClient client = harness.CreateClient();

        HttpResponseMessage response = await client.GetAsync("/acme/directory", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Contains(
            "https://docs.tamemycerts.com/acme-server/problems/httpsRequired",
            await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken),
            StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_refusal_is_logged_once_at_Information_with_the_callers_address_and_the_protocol()
    {
        using AcmeServerHarness harness = Over(s_legacy[3]).WithSetting("Logging:LogLevel:Default", "Information");
        using HttpClient client = harness.CreateClient();

        await client.GetAsync("/acme/directory", TestContext.Current.CancellationToken);

        LogCaptureEntry entry = Assert.Single(
            harness.Log.Entries,
            e => e.Message.Contains("tlsVersionUnsupported", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Information, entry.Level);
        Assert.Equal(
            "A request from 203.0.113.10 arrived over the TLS protocol Tls11 and is answered 403 tlsVersionUnsupported.",
            entry.Message);
    }

    [Fact]
    public async Task A_refusal_without_a_client_address_names_it_unknown()
    {
        using AcmeServerHarness harness = Over(s_legacy[2]).WithSetting("Logging:LogLevel:Default", "Information");
        harness.RemoteIpAddress = null;
        using HttpClient client = harness.CreateClient();

        await client.GetAsync("/acme/directory", TestContext.Current.CancellationToken);

        Assert.Single(
            harness.Log.Entries,
            e => e.Message.StartsWith("A request from unknown arrived over the TLS protocol Tls and is answered", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(SslProtocols.Tls12, "Tls12")]
    [InlineData(SslProtocols.Tls13, "Tls13")]
    [InlineData(null, "None")]
    public async Task The_protocol_of_every_request_served_is_logged_at_Debug(SslProtocols? protocol, string named)
    {
        using AcmeServerHarness harness = Over(protocol).WithSetting(Category, "Debug");
        using HttpClient client = harness.CreateClient();

        await client.GetAsync("/acme/directory", TestContext.Current.CancellationToken);
        await client.GetAsync("/health/live", TestContext.Current.CancellationToken);

        LogCaptureEntry[] entries = [.. harness.Log.Entries.Where(e => e.Message.Contains("arrived over the TLS protocol", StringComparison.Ordinal))];
        Assert.Equal(2, entries.Length);
        Assert.All(entries, entry =>
        {
            Assert.Equal(LogLevel.Debug, entry.Level);
            Assert.Equal($"A request from 203.0.113.10 arrived over the TLS protocol {named}.", entry.Message);
        });
    }

    [Fact]
    public async Task The_protocol_of_a_request_served_is_not_logged_at_the_default_level()
    {
        using AcmeServerHarness harness = Over(SslProtocols.Tls13);
        using HttpClient client = harness.CreateClient();

        await client.GetAsync("/acme/directory", TestContext.Current.CancellationToken);

        Assert.DoesNotContain(harness.Log.Entries, e => e.Message.Contains("arrived over the TLS protocol", StringComparison.Ordinal));
    }
}
