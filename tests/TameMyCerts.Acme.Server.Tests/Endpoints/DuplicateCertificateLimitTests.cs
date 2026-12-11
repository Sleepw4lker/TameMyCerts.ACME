using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// The duplicate certificate limit (ADR 0076): newOrder is refused once certificates for exactly its
/// Identifier set have been issued as often as the limit allows within the window, across Accounts.
/// The count is the Issuance Records, so each test obtains real certificates through the faked
/// Certification Authority and then orders again. The clock starts at 2026-03-01T12:00:00Z.
/// </summary>
public sealed class DuplicateCertificateLimitTests
{
    private const string DnsName = "www.example.test";
    private const string OtherDnsName = "api.example.test";
    private const string TemplateName = "AcmeWebServer";

    private static AcmeServerHarness Harness(int count = 2) =>
        new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec(TemplateName))
            .WithSetting("Logging:LogLevel:Default", "Information")
            .WithSetting("Acme:RateLimiting:DuplicateCertificate:Count", count.ToString(System.Globalization.CultureInfo.InvariantCulture));

    private static async Task<X509Certificate2> ObtainAsync(
        AcmeServerHarness harness,
        AcmeTestClient client,
        params string[] dnsNames)
    {
        // Registering twice would forget the Account's URL, so a client that has one is not registered again.
        if (client.AccountUrl is null)
        {
            await client.RegisterAsync(TestContext.Current.CancellationToken);
        }

        string[] names = dnsNames.Length is 0 ? [DnsName] : dnsNames;
        using ECDsa key = CertificateSigningRequests.NewKey();
        AcmeResponse order = await client.MakeReadyAsync(
            harness,
            TestContext.Current.CancellationToken,
            [.. names.Select(name => ("dns", name))]);
        AcmeResponse finalized = await client.FinalizeAsync(
            order,
            CertificateSigningRequests.WithoutSubject(key, names),
            TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);

        return harness.CertificationAuthorityClient.Issued[^1];
    }

    private static Task<AcmeResponse> OrderAsync(AcmeTestClient client, params string[] dnsNames) =>
        client.NewOrderAsync(
            AcmeTestClient.OrderPayload(null, null, [.. dnsNames.Select(name => ("dns", name))]),
            TestContext.Current.CancellationToken);

    [Fact]
    public async Task An_Order_is_placed_while_fewer_certificates_than_the_limit_were_issued_for_its_identifiers()
    {
        using AcmeServerHarness harness = Harness(count: 2);
        using AcmeTestClient client = new(harness);
        await ObtainAsync(harness, client);

        AcmeResponse next = await OrderAsync(client, DnsName);

        Assert.Equal(HttpStatusCode.Created, next.StatusCode);
        Assert.Empty(harness.AuditSink.Of(AuditEvents.DuplicateCertificateRefused));
    }

    [Fact]
    public async Task An_Order_is_refused_at_the_limit_with_rateLimited_and_a_Retry_After_until_the_oldest_certificate_ages_out()
    {
        using AcmeServerHarness harness = Harness(count: 2);
        using AcmeTestClient client = new(harness);
        await ObtainAsync(harness, client);
        harness.Clock.Advance(TimeSpan.FromHours(1));
        await ObtainAsync(harness, client);
        harness.Clock.Advance(TimeSpan.FromHours(1));

        AcmeResponse refused = await OrderAsync(client, DnsName);

        // The first certificate was issued two hours ago and counts for seven days.
        string retryAfter = (TimeSpan.FromDays(7) - TimeSpan.FromHours(2)).TotalSeconds.ToString(System.Globalization.CultureInfo.InvariantCulture);
        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.Equal(retryAfter, refused.Header("Retry-After"));
        Assert.Equal(
            $$"""{"type":"urn:ietf:params:acme:error:rateLimited","detail":"Too many certificates (2) have already been issued for exactly this set of identifiers (www.example.test) in the last 168 hours; retry after {{retryAfter}} seconds. This limit applies to every Account.","status":429}""",
            refused.Body);
        Assert.NotNull(refused.ReplayNonce);
    }

    [Fact]
    public async Task A_refusal_is_logged_as_Information_and_written_as_an_Audit_Event_naming_who_asked()
    {
        using AcmeServerHarness harness = Harness(count: 1);
        using AcmeTestClient client = new(harness);
        await ObtainAsync(harness, client);

        AcmeResponse refused = await OrderAsync(client, DnsName);

        LogCaptureEntry entry = Assert.Single(
            harness.Log.Entries,
            e => e.Message.Contains("DuplicateCertificate rate limit refused", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Information, entry.Level);
        Assert.Contains($"Account {client.AccountId} for {DnsName} from 203.0.113.10", entry.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(harness.Log.Entries, e => e.Message.Contains("was answered 429", StringComparison.Ordinal));
        AuditEvent audit = harness.AuditSink.One(AuditEvents.DuplicateCertificateRefused);
        Assert.Equal(AuditEventSeverity.Warning, audit.Severity);
        Assert.Equal("Refused", audit.Field(AuditFieldNames.Outcome));
        Assert.Equal(client.Key.Thumbprint, audit.Field(AuditFieldNames.AccountThumbprint));
        Assert.Equal(client.AccountId, audit.Field(AuditFieldNames.AccountId));
        Assert.Equal("dns:www.example.test", audit.Field(AuditFieldNames.Identifiers));
        Assert.Equal("203.0.113.10", audit.Field(AuditFieldNames.SourceAddress));
        Assert.Equal(refused.Header("Retry-After"), audit.Field(AuditFieldNames.RetryAfterSeconds));
    }

    [Fact]
    public async Task The_window_slides_and_a_certificate_stops_counting_when_it_leaves_it()
    {
        using AcmeServerHarness harness = Harness(count: 2);
        using AcmeTestClient client = new(harness);
        await ObtainAsync(harness, client);
        harness.Clock.Advance(TimeSpan.FromDays(1));
        await ObtainAsync(harness, client);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await OrderAsync(client, DnsName)).StatusCode);

        // The first certificate is exactly a window old and still counts; a second later it does not,
        // and the allowance has come back one certificate at a time.
        harness.Clock.Advance(TimeSpan.FromDays(6));
        AcmeResponse atTheEdge = await OrderAsync(client, DnsName);
        harness.Clock.Advance(TimeSpan.FromSeconds(1));
        AcmeResponse afterwards = await OrderAsync(client, DnsName);

        Assert.Equal(HttpStatusCode.TooManyRequests, atTheEdge.StatusCode);
        Assert.Equal("1", atTheEdge.Header("Retry-After"));
        Assert.Equal(HttpStatusCode.Created, afterwards.StatusCode);
    }

    [Fact]
    public async Task Accounts_share_the_limit()
    {
        using AcmeServerHarness harness = Harness(count: 2);
        using AcmeTestClient first = new(harness);
        using AcmeTestClient second = new(harness);
        using AcmeTestClient third = new(harness);
        await ObtainAsync(harness, first);
        await ObtainAsync(harness, second);
        await third.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse refused = await OrderAsync(third, DnsName);

        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.Equal(third.AccountId, harness.AuditSink.One(AuditEvents.DuplicateCertificateRefused).Field(AuditFieldNames.AccountId));
    }

    [Fact]
    public async Task The_identifier_set_is_compared_by_type_and_lowercased_value_whatever_the_order_or_repetition()
    {
        using AcmeServerHarness harness = Harness(count: 1);
        using AcmeTestClient client = new(harness);
        await ObtainAsync(harness, client, DnsName, OtherDnsName);

        AcmeResponse reordered = await OrderAsync(client, OtherDnsName.ToUpperInvariant(), DnsName.ToUpperInvariant(), OtherDnsName);

        Assert.Equal(HttpStatusCode.TooManyRequests, reordered.StatusCode);
    }

    [Fact]
    public async Task A_different_set_of_identifiers_is_not_held_to_the_limit_of_another()
    {
        using AcmeServerHarness harness = Harness(count: 1);
        using AcmeTestClient client = new(harness);
        await ObtainAsync(harness, client, DnsName);

        AcmeResponse superset = await OrderAsync(client, DnsName, OtherDnsName);
        AcmeResponse subset = await OrderAsync(client, OtherDnsName);

        Assert.Equal(HttpStatusCode.Created, superset.StatusCode);
        Assert.Equal(HttpStatusCode.Created, subset.StatusCode);
    }

    [Fact]
    public async Task An_Order_the_Renewal_Exemption_covers_is_not_checked_but_a_plain_one_for_the_same_identifiers_is()
    {
        using AcmeServerHarness harness = Harness(count: 1);
        using AcmeTestClient client = new(harness);
        X509Certificate2 predecessor = await ObtainAsync(harness, client);
        harness.ActiveDirectory.Replace(new CertificateTemplateSpec(TemplateName) { MajorRevision = 101 });
        harness.Clock.Advance(TimeSpan.FromMinutes(5));
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AcmeResponse plain = await OrderAsync(client, DnsName);
        AcmeResponse renewal = await client.NewOrderAsync(
            AcmeTestClient.OrderPayload(null, AcmeTestClient.CertificateIdOf(predecessor), [("dns", DnsName)]),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.TooManyRequests, plain.StatusCode);
        Assert.Equal(HttpStatusCode.Created, renewal.StatusCode);
    }

    [Fact]
    public async Task A_Replacement_Claim_outside_the_Renewal_Window_earns_no_exemption_from_it()
    {
        using AcmeServerHarness harness = Harness(count: 1);
        using AcmeTestClient client = new(harness);
        X509Certificate2 predecessor = await ObtainAsync(harness, client);

        AcmeResponse early = await client.NewOrderAsync(
            AcmeTestClient.OrderPayload(null, AcmeTestClient.CertificateIdOf(predecessor), [("dns", DnsName)]),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.TooManyRequests, early.StatusCode);
        Assert.Contains("every Account", early.Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_refused_Replacement_Claim_is_told_so_rather_than_counted_as_a_duplicate()
    {
        using AcmeServerHarness harness = Harness(count: 1);
        using AcmeTestClient client = new(harness);
        await ObtainAsync(harness, client);

        AcmeResponse unknown = await client.NewOrderAsync(
            AcmeTestClient.OrderPayload(null, "aaaa.bbbb", [("dns", DnsName)]),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, unknown.StatusCode);
    }

    [Fact]
    public async Task A_count_of_zero_switches_the_limit_off()
    {
        using AcmeServerHarness harness = Harness(count: 0);
        using AcmeTestClient client = new(harness);

        for (int issued = 0; issued < 7; issued++)
        {
            await ObtainAsync(harness, client);
        }

        Assert.Equal(HttpStatusCode.Created, (await OrderAsync(client, DnsName)).StatusCode);
    }

    [Fact]
    public async Task Switching_rate_limiting_off_switches_the_limit_off_with_the_rest()
    {
        using AcmeServerHarness harness = Harness(count: 1).WithSetting("Acme:RateLimiting:Enabled", "false");
        using AcmeTestClient client = new(harness);
        await ObtainAsync(harness, client);

        Assert.Equal(HttpStatusCode.Created, (await OrderAsync(client, DnsName)).StatusCode);
    }

    [Fact]
    public async Task The_limit_is_five_certificates_in_seven_days_unless_configured()
    {
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec(TemplateName));
        using AcmeTestClient client = new(harness);

        for (int issued = 0; issued < 5; issued++)
        {
            await ObtainAsync(harness, client);
        }

        Assert.Equal(HttpStatusCode.TooManyRequests, (await OrderAsync(client, DnsName)).StatusCode);
    }

    [Fact]
    public async Task A_new_count_takes_effect_on_a_reload_without_a_restart()
    {
        using AcmeServerHarness harness = Harness(count: 1);
        using AcmeTestClient client = new(harness);
        await ObtainAsync(harness, client);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await OrderAsync(client, DnsName)).StatusCode);

        harness.ReloadConfiguration("Acme:RateLimiting:DuplicateCertificate:Count", "2");

        Assert.Equal(HttpStatusCode.Created, (await OrderAsync(client, DnsName)).StatusCode);
    }

    [Theory]
    [InlineData("10675199.00:00:00")]
    [InlineData("1000000.00:00:00")]
    public async Task A_window_reaching_back_past_the_calendar_counts_every_certificate_rather_than_failing_newOrder(string window)
    {
        // The validator asks only for a positive window, and "now - Window" before year 1 threw
        // ArgumentOutOfRangeException on every newOrder: a 500 for every client. A window that long
        // means every certificate ever issued, as an Account dormancy that long means never.
        using AcmeServerHarness harness = Harness(count: 1)
            .WithSetting("Acme:RateLimiting:DuplicateCertificate:Window", window);
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse first = await OrderAsync(client, DnsName);
        Assert.Equal(HttpStatusCode.Created, first.StatusCode);
        await ObtainAsync(harness, client);
        harness.Clock.Advance(TimeSpan.FromDays(400));

        AcmeResponse again = await OrderAsync(client, DnsName);

        Assert.Equal(HttpStatusCode.TooManyRequests, again.StatusCode);
    }
}
