using System.Data.Common;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// The Renewal Exemption of an Order without a Replacement Claim (ADR 0049): an Order whose
/// Identifier set equals that of a certificate the same Account was issued, and which has not
/// expired or expired at most thirty days ago, takes no permit from the newOrder limit or the
/// Identifier budget, as an Order replacing a certificate inside its Renewal Window does. A client
/// that does not use renewal information renews the same way, and one Account often renews a whole
/// fleet. The duplicate certificate limit still applies to it. The Certification Authority is
/// faked at the port and issues from 2026-03-01T12:00:00Z, which the clock also starts at.
/// </summary>
public sealed class RenewalOfAHeldIdentifierSetTests
{
    private const string DnsName = "www.example.test";
    private const string OtherDnsName = "api.example.test";
    private const string UnrelatedDnsName = "other.example.test";
    private const string TemplateName = "AcmeWebServer";

    private static AcmeServerHarness Harness(int newOrderPermits = 1) =>
        new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec(TemplateName))
            .WithSetting("Acme:RateLimiting:NewOrder:PermitLimit", newOrderPermits.ToString(System.Globalization.CultureInfo.InvariantCulture));

    private static async Task<X509Certificate2> ObtainAsync(AcmeServerHarness harness, AcmeTestClient client, params string[] dnsNames)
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
    public async Task An_Order_for_the_Identifier_set_of_a_certificate_the_Account_holds_takes_no_newOrder_permit()
    {
        // The Order that obtained the certificate spent the window's one permit, so an Order that
        // was counted would be refused here.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await ObtainAsync(harness, client);

        AcmeResponse renewal = await OrderAsync(client, DnsName);

        Assert.Equal(HttpStatusCode.Created, renewal.StatusCode);
    }

    [Fact]
    public async Task The_Identifier_set_is_compared_by_type_and_lowercased_value_whatever_the_order_or_repetition()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await ObtainAsync(harness, client, DnsName, OtherDnsName);

        AcmeResponse renewal = await OrderAsync(client, OtherDnsName.ToUpperInvariant(), DnsName, OtherDnsName);

        Assert.Equal(HttpStatusCode.Created, renewal.StatusCode);
    }

    [Fact]
    public async Task An_Order_for_the_Identifier_set_of_a_certificate_the_Account_holds_takes_nothing_from_the_Identifier_budget()
    {
        // The budget is as small as it may be and is spent to the last permit before the renewal.
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec(TemplateName))
            .WithSetting("Acme:RateLimiting:NewOrderIdentifiers:PermitLimit", "100");
        using AcmeTestClient client = new(harness);
        await ObtainAsync(harness, client);
        string names = string.Join(",", Enumerable.Range(0, 99).Select(i => $$"""{"type":"dns","value":"bulk{{i}}.example.test"}"""));
        AcmeResponse spendTheRest = await client.NewOrderAsync($$"""{"identifiers":[{{names}}]}""", TestContext.Current.CancellationToken);

        AcmeResponse renewal = await OrderAsync(client, DnsName);

        Assert.Equal(HttpStatusCode.Created, spendTheRest.StatusCode);
        Assert.Equal(HttpStatusCode.Created, renewal.StatusCode);
    }

    [Fact]
    public async Task An_Order_for_a_superset_or_a_subset_of_a_held_Identifier_set_is_counted()
    {
        // Room for two counted Orders: the one that obtained the certificate spends the first, the
        // superset the other, and the subset is refused.
        using AcmeServerHarness harness = Harness(newOrderPermits: 2);
        using AcmeTestClient client = new(harness);
        await ObtainAsync(harness, client, DnsName, OtherDnsName);

        AcmeResponse superset = await OrderAsync(client, DnsName, OtherDnsName, UnrelatedDnsName);
        AcmeResponse subset = await OrderAsync(client, DnsName);

        Assert.Equal(HttpStatusCode.Created, superset.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, subset.StatusCode);
        Assert.Contains("this Account", subset.Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_certificate_another_Account_holds_for_the_Identifier_set_earns_this_Account_nothing()
    {
        // Same Account only: an exemption another Account's certificate granted would let anyone
        // dodge their own limit with someone else's names, and would tell them whose names they are.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient holder = new(harness);
        using AcmeTestClient other = new(harness);
        await ObtainAsync(harness, holder);
        await other.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse spent = await OrderAsync(other, UnrelatedDnsName);

        AcmeResponse refused = await OrderAsync(other, DnsName);

        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.Contains("this Account", refused.Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_certificate_that_expired_less_than_thirty_days_ago_still_earns_the_exemption()
    {
        // A four-week certificate, expired 29 days, 23 hours, 59 minutes and 59 seconds ago. The
        // newOrder window of the Order that obtained the certificate has long ended, so another
        // Order spends the new window's one permit first, and only an exempt Order is placed after
        // it.
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.Lifetime = TimeSpan.FromDays(28);
        using AcmeTestClient client = new(harness);
        await ObtainAsync(harness, client);
        harness.Clock.Advance(TimeSpan.FromDays(28 + 30) - TimeSpan.FromSeconds(1));
        AcmeResponse other = await OrderAsync(client, UnrelatedDnsName);
        AcmeResponse renewal = await OrderAsync(client, DnsName);

        Assert.Equal(HttpStatusCode.Created, other.StatusCode);
        Assert.Equal(HttpStatusCode.Created, renewal.StatusCode);
    }

    [Fact]
    public async Task A_certificate_that_expired_thirty_days_ago_earns_no_exemption()
    {
        // Thirty days past expiry is when the retention sweep deletes the Issuance Record, so the
        // evidence of the certificate is gone from then on whether or not the sweep has run.
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.Lifetime = TimeSpan.FromDays(28);
        using AcmeTestClient client = new(harness);
        await ObtainAsync(harness, client);
        harness.Clock.Advance(TimeSpan.FromDays(28 + 30));

        // The newOrder window of the Order that obtained the certificate has long ended, so
        // another Order spends the new window's one permit, and an Order that is counted is
        // refused after it.
        AcmeResponse other = await OrderAsync(client, "other.example.test");
        AcmeResponse renewal = await OrderAsync(client, DnsName);

        Assert.Equal(HttpStatusCode.Created, other.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, renewal.StatusCode);
        Assert.Contains("this Account", renewal.Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task One_certificate_grants_one_exemption_however_its_Order_ends()
    {
        // Deactivating an Authorization makes the exempt Order invalid; the next Order for the
        // same names is not exempt again, since the certificate has granted its one exemption.
        // Room for two counted Orders: the one that obtained the certificate spends the first, the
        // second renewal the other, and the third hears rateLimited.
        using AcmeServerHarness harness = Harness(newOrderPermits: 2);
        using AcmeTestClient client = new(harness);
        await ObtainAsync(harness, client);

        AcmeResponse exempt = await OrderAsync(client, DnsName);
        await GiveUpAsync(client, exempt);
        AcmeResponse counted = await OrderAsync(client, DnsName);
        await GiveUpAsync(client, counted);
        AcmeResponse refused = await OrderAsync(client, DnsName);

        Assert.Equal(HttpStatusCode.Created, exempt.StatusCode);
        Assert.Equal(HttpStatusCode.Created, counted.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.Contains("this Account", refused.Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_exempt_Order_s_moment_is_kept_on_the_record_of_the_certificate_it_renews()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        X509Certificate2 held = await ObtainAsync(harness, client);
        harness.Clock.Advance(TimeSpan.FromHours(1));
        DateTime placedAt = harness.Clock.GetUtcNow().UtcDateTime;

        AcmeResponse renewal = await OrderAsync(client, DnsName);

        Assert.Equal(HttpStatusCode.Created, renewal.StatusCode);
        Assert.Equal(placedAt, (await RecordOfAsync(harness, held)).RenewalExemptionGrantedAtUtc);
    }

    [Fact]
    public async Task Each_renewal_is_exempt_on_the_certificate_the_last_one_issued()
    {
        // Every certificate grants one exemption, so a chain of renewals is never counted: the
        // first certificate's Order spends the window's one permit, and four more follow.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        for (int issued = 0; issued < 5; issued++)
        {
            await ObtainAsync(harness, client);
        }

        Assert.Equal(5, harness.CertificationAuthorityClient.Issued.Count);
    }

    [Fact]
    public async Task The_duplicate_certificate_limit_still_refuses_the_sixth_renewal_in_seven_days()
    {
        // The default limit, five certificates for one Identifier set in seven days. The first is
        // counted, the next four are exempt renewals, and the sixth Order is counted after all,
        // spending the window's second permit, and then refused by the duplicate certificate limit.
        using AcmeServerHarness harness = Harness(newOrderPermits: 2);
        using AcmeTestClient client = new(harness);

        for (int issued = 0; issued < 5; issued++)
        {
            await ObtainAsync(harness, client);
        }

        AcmeResponse sixth = await OrderAsync(client, DnsName);
        AcmeResponse other = await OrderAsync(client, UnrelatedDnsName);

        Assert.Equal(HttpStatusCode.TooManyRequests, sixth.StatusCode);
        Assert.Contains("every Account", sixth.Body, StringComparison.Ordinal);
        Assert.Equal(client.AccountId, harness.AuditSink.One(AuditEvents.DuplicateCertificateRefused).Field(AuditFieldNames.AccountId));
        Assert.Equal(HttpStatusCode.TooManyRequests, other.StatusCode);
        Assert.Contains("this Account", other.Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_renewal_the_duplicate_certificate_limit_refuses_with_no_permit_left_hears_the_newOrder_limit_and_writes_no_Audit_Event()
    {
        // The duplicate refusal is an Audit Event, so it must not come free: a client looping on
        // it would otherwise write events at line rate (ADR 0076).
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        for (int issued = 0; issued < 5; issued++)
        {
            await ObtainAsync(harness, client);
        }

        AcmeResponse sixth = await OrderAsync(client, DnsName);

        Assert.Equal(HttpStatusCode.TooManyRequests, sixth.StatusCode);
        Assert.Contains("this Account", sixth.Body, StringComparison.Ordinal);
        Assert.Empty(harness.AuditSink.Of(AuditEvents.DuplicateCertificateRefused));
    }

    [Fact]
    public async Task An_Order_replacing_a_certificate_outside_its_Renewal_Window_for_the_same_Identifier_set_is_exempt_as_a_renewal()
    {
        // A client that uses renewal information is not worse off than one that does not: its
        // claim earns no exemption outside the Renewal Window, but its Identifier set does.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        X509Certificate2 held = await ObtainAsync(harness, client);

        AcmeResponse renewal = await client.NewOrderAsync(
            AcmeTestClient.OrderPayload(null, AcmeTestClient.CertificateIdOf(held), [("dns", DnsName)]),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, renewal.StatusCode);
        Assert.Equal(AcmeTestClient.CertificateIdOf(held), RawJson.Text(renewal.Body, "replaces"));
    }

    [Fact]
    public async Task An_Order_whose_Replacement_Claim_is_refused_is_counted_even_for_a_held_Identifier_set()
    {
        // A refused claim is an oracle about who holds a certificate, so it spends a permit
        // whatever the names: room for two counted Orders, the one that obtained the certificate
        // and the refused claim, and the third is refused for the window.
        using AcmeServerHarness harness = Harness(newOrderPermits: 2);
        using AcmeTestClient client = new(harness);
        await ObtainAsync(harness, client);

        AcmeResponse unknown = await client.NewOrderAsync(
            AcmeTestClient.OrderPayload(null, "aaaa.bbbb", [("dns", DnsName)]),
            TestContext.Current.CancellationToken);
        AcmeResponse next = await OrderAsync(client, UnrelatedDnsName);

        Assert.Equal(HttpStatusCode.NotFound, unknown.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, next.StatusCode);
    }

    [Fact]
    public async Task Of_two_Orders_racing_for_one_certificate_s_exemption_the_one_that_loses_is_counted()
    {
        // Another Order is granted the exemption just before this one writes its own, the way a
        // second request at the same moment on another node would be.
        ExemptionGrantedMeanwhile meanwhile = new();
        using AcmeServerHarness harness = Harness()
            .WithSetting("Logging:LogLevel:Default", "Information")
            .WithDatabaseInterceptor(meanwhile);
        meanwhile.Harness = harness;
        using AcmeTestClient client = new(harness);
        X509Certificate2 held = await ObtainAsync(harness, client);
        meanwhile.Armed = true;

        AcmeResponse lost = await OrderAsync(client, DnsName);

        Assert.NotNull(meanwhile.GrantedAtUtc);
        Assert.Single(harness.Log.Entries, entry => entry.Message.Contains("another Order was granted the certificate's Renewal Exemption first", StringComparison.Ordinal));
        Assert.Equal(HttpStatusCode.TooManyRequests, lost.StatusCode);
        Assert.Contains("this Account", lost.Body, StringComparison.Ordinal);
        Assert.Equal(meanwhile.GrantedAtUtc, (await RecordOfAsync(harness, held)).RenewalExemptionGrantedAtUtc);
    }

    /// <summary>Deactivates the Order's first Authorization, which makes the Order invalid.</summary>
    private static async Task GiveUpAsync(AcmeTestClient client, AcmeResponse order)
    {
        AcmeResponse deactivated = await client.PostAsync(
            RawJson.Strings(order.Body, "authorizations")[0],
            """{"status":"deactivated"}""",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, deactivated.StatusCode);
    }

    private static async Task<IssuanceRecord> RecordOfAsync(AcmeServerHarness harness, X509Certificate2 certificate)
    {
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();
        IssuanceRecord? record = await scope.ServiceProvider
            .GetRequiredService<IssuanceRecordStore>()
            .FindByCertificateThumbprintAsync(IssuedCertificate.ThumbprintOf(certificate), TestContext.Current.CancellationToken);

        return Assert.IsType<IssuanceRecord>(record);
    }

    /// <summary>
    /// Once armed, grants the Renewal Exemption of every Issuance Record on a context of its own
    /// when the request begins the transaction in which it writes its own grant: after it has found
    /// the certificate, whatever else it did, and before its write.
    /// </summary>
    private sealed class ExemptionGrantedMeanwhile : DbTransactionInterceptor
    {
        public AcmeServerHarness? Harness { get; set; }

        public bool Armed { get; set; }

        /// <summary>The moment written, once it has been.</summary>
        public DateTime? GrantedAtUtc { get; private set; }

        public override async ValueTask<InterceptionResult<DbTransaction>> TransactionStartingAsync(
            DbConnection connection,
            TransactionStartingEventData eventData,
            InterceptionResult<DbTransaction> result,
            CancellationToken cancellationToken = default)
        {
            if (Armed && GrantedAtUtc is null)
            {
                DateTime grantedAt = Harness!.Clock.GetUtcNow().UtcDateTime.AddSeconds(-1);
                GrantedAtUtc = grantedAt;
                await using AsyncServiceScope scope = Harness.Services.CreateAsyncScope();
                await scope.ServiceProvider.GetRequiredService<AcmeDbContext>().IssuanceRecords.ExecuteUpdateAsync(
                    setters => setters.SetProperty(record => record.RenewalExemptionGrantedAtUtc, grantedAt),
                    cancellationToken);
            }

            return result;
        }
    }
}
