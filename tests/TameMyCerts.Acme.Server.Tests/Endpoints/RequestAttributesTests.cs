using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// What a submission tells the Certification Authority about the enrolling client (ADR 0087):
/// the <c>TmcAcme*</c> request attributes, from the finalize request through to the port.
/// </summary>
public sealed class RequestAttributesTests
{
    private const string DnsName = "www.example.test";
    private const string TemplateName = "AcmeWebServer";

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec(TemplateName))
            .WithSetting("Acme:RateLimiting:DuplicateCertificate:Count", "0");

    private static AcmeServerHarness RecordingClient() =>
        Harness().WithSetting("Acme:Issuance:RecordClientInRequest", "true");

    private static async Task<CertificateSubmission> FinalizeAsync(
        AcmeServerHarness harness,
        AcmeTestClient client,
        string? replaces = null,
        params (string Type, string Value)[] identifiers)
    {
        (string Type, string Value)[] named = identifiers.Length > 0 ? identifiers : [("dns", DnsName)];
        AcmeResponse order = await client.MakeReadyReplacingAsync(harness, replaces, TestContext.Current.CancellationToken, named);
        using ECDsa key = CertificateSigningRequests.NewKey();

        AcmeResponse finalized = await client.FinalizeAsync(
            order,
            CertificateSigningRequests.WithoutSubject(key, [.. named.Select(identifier => identifier.Value)]),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);

        return harness.CertificationAuthorityClient.Submissions[^1];
    }

    private static string Value(CertificateSubmission submission, string name) =>
        Assert.Single(submission.Attributes!, attribute => attribute.Name == name).Value;

    [Fact]
    public async Task A_submission_describes_who_asked_and_how_the_name_was_proved()
    {
        using AcmeServerHarness harness = RecordingClient();
        using AcmeTestClient client = new(harness);
        client.Http.DefaultRequestHeaders.UserAgent.ParseAdd("certbot/2.9.0");
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        CertificateSubmission submission = await FinalizeAsync(harness, client);

        Assert.Equal("203.0.113.10", Value(submission, RequestAttributeNames.ClientIp));
        Assert.Equal("certbot/2.9.0", Value(submission, RequestAttributeNames.ClientUserAgent));
        Assert.Equal(client.AccountUrl, Value(submission, RequestAttributeNames.Account));
        Assert.StartsWith(AcmeServerHarness.BaseUrl + "/acme/order/", Value(submission, RequestAttributeNames.Order), StringComparison.Ordinal);
        Assert.NotEmpty(Value(submission, RequestAttributeNames.CorrelationId));
        Assert.Equal("http-01", Value(submission, RequestAttributeNames.Validations));
        Assert.NotEmpty(Value(submission, RequestAttributeNames.ServerVersion));
        Assert.DoesNotContain(submission.Attributes!, attribute => attribute.Name == RequestAttributeNames.Replaces);
        Assert.StartsWith("CertificateTemplate:" + TemplateName + "\nTmcAcmeClientIp:203.0.113.10\n", submission.RenderAttributes(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("::ffff:192.0.2.10", "192.0.2.10")]
    [InlineData("2001:db8::10", "2001:db8::10")]
    public async Task The_client_IP_is_an_IPv4_client_as_IPv4_and_an_IPv6_client_as_it_is(string remote, string sent)
    {
        using AcmeServerHarness harness = RecordingClient();
        harness.RemoteIpAddress = IPAddress.Parse(remote);
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        CertificateSubmission submission = await FinalizeAsync(harness, client);

        Assert.Equal(sent, Value(submission, RequestAttributeNames.ClientIp));
    }

    [Fact]
    public async Task The_correlation_ID_is_the_one_the_issuance_Audit_Event_carries()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        CertificateSubmission submission = await FinalizeAsync(harness, client);

        Assert.Equal(
            harness.AuditSink.One(AuditEvents.CertificateIssued).Field(AuditFieldNames.CorrelationId),
            Value(submission, RequestAttributeNames.CorrelationId));
    }

    [Fact]
    public async Task A_renewal_names_the_serial_number_of_the_certificate_it_replaces()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 predecessor = await client.ObtainCertificateAsync(harness, key, TestContext.Current.CancellationToken, DnsName);

        CertificateSubmission submission = await FinalizeAsync(harness, client, AcmeTestClient.CertificateIdOf(predecessor));

        Assert.Equal(predecessor.SerialNumber, Value(submission, RequestAttributeNames.Replaces));
    }

    [Fact]
    public async Task A_name_proved_by_an_Authorization_reused_from_an_earlier_Order_is_recorded_with_the_Challenge_that_proved_it()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await FinalizeAsync(harness, client);

        // The second Order is placed while the first Order's Authorization is still valid, so it
        // is ready at once, with no Challenge answered for it.
        AcmeResponse order = await client.NewOrderAsync(
            AcmeTestClient.OrderPayload(null, null, [("dns", DnsName)]),
            TestContext.Current.CancellationToken);
        using ECDsa key = CertificateSigningRequests.NewKey();
        AcmeResponse finalized = await client.FinalizeAsync(
            order,
            CertificateSigningRequests.WithoutSubject(key, DnsName),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        Assert.Equal(2, harness.CertificationAuthorityClient.Submissions.Count);
        Assert.Equal("http-01", Value(harness.CertificationAuthorityClient.Submissions[^1], RequestAttributeNames.Validations));
    }

    [Fact]
    public async Task Names_proved_by_the_same_Challenge_type_list_it_once()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        CertificateSubmission submission = await FinalizeAsync(harness, client, null, ("dns", "www.example.test"), ("dns", "api.other.test"));

        Assert.Equal("http-01", Value(submission, RequestAttributeNames.Validations));
    }

    [Fact]
    public async Task The_request_attribute_is_the_distinct_sorted_types_of_the_validation_the_issuance_Audit_Event_records_per_name()
    {
        using AcmeServerHarness harness = Harness();
        harness.DnsResolver.WithZone("example.test", "ns1.example.test", IPAddress.Parse("192.0.2.53"));
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        // A wildcard can only be proved by dns-01, the other name by http-01.
        CertificateSubmission submission = await FinalizeAsync(harness, client, null, ("dns", "*.example.test"), ("dns", DnsName));

        string validation = Value(submission, RequestAttributeNames.Validations);
        Assert.Equal("dns-01,http-01", validation);

        string audited = harness.AuditSink.One(AuditEvents.CertificateIssued).Field(AuditFieldNames.Validation)!;
        Assert.Equal("dns:*.example.test dns:" + DnsName, harness.AuditSink.One(AuditEvents.CertificateIssued).Field(AuditFieldNames.Identifiers));
        Assert.Equal("dns-01=1 http-01=2", audited);
        Assert.Equal(
            validation,
            string.Join(',', audited.Split(' ').Select(group => group.Split('=')[0])));
    }

    [Fact]
    public async Task The_issuance_Audit_Event_names_the_Challenge_that_proved_a_name_an_earlier_Order_proved()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await FinalizeAsync(harness, client);

        AcmeResponse order = await client.NewOrderAsync(
            AcmeTestClient.OrderPayload(null, null, [("dns", DnsName)]),
            TestContext.Current.CancellationToken);
        using ECDsa key = CertificateSigningRequests.NewKey();
        AcmeResponse finalized = await client.FinalizeAsync(
            order,
            CertificateSigningRequests.WithoutSubject(key, DnsName),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        Assert.Equal(
            "http-01=1",
            harness.AuditSink.Of(AuditEvents.CertificateIssued)[^1].Field(AuditFieldNames.Validation));
    }

    [Fact]
    public async Task By_default_the_address_and_the_User_Agent_are_left_out_and_nothing_else()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        client.Http.DefaultRequestHeaders.UserAgent.ParseAdd("certbot/2.9.0");
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        CertificateSubmission submission = await FinalizeAsync(harness, client);

        Assert.Equal(
            [
                RequestAttributeNames.Account,
                RequestAttributeNames.Order,
                RequestAttributeNames.CorrelationId,
                RequestAttributeNames.Validations,
                RequestAttributeNames.ServerVersion,
            ],
            submission.Attributes!.Select(attribute => attribute.Name));
    }

    [Fact]
    public async Task A_User_Agent_that_tries_to_start_an_attribute_of_its_own_does_not_reach_the_Certification_Authority_as_one()
    {
        using AcmeServerHarness harness = RecordingClient();
        using AcmeTestClient client = new(harness);
        // A header cannot carry CR or LF, so the hostile value uses the other line breaks.
        client.Http.DefaultRequestHeaders.TryAddWithoutValidation("User-Agent", "curl/8.0\u0085san:upn=admin@contoso.com\u2028ExpirationDate:+5y");
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        CertificateSubmission submission = await FinalizeAsync(harness, client);

        string[] lines = submission.RenderAttributes().Split('\n');
        Assert.DoesNotContain(lines, line => line.StartsWith("san:", StringComparison.Ordinal) || line.StartsWith("ExpirationDate:", StringComparison.Ordinal));
        Assert.Equal(1 + 7, lines.Length);
    }
}
