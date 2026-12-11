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
/// The Renewal Exemption (ADR 0049): an Order whose Replacement Claim names a Predecessor
/// Certificate inside its Renewal Window takes no permit from the newOrder limit. A Template
/// Revision bump tells a whole fleet to renew at once (ADR 0012), and throttling a re-enrollment
/// an administrator deliberately triggered would defeat the point of it. The Certification
/// Authority is faked at the port; it issues for a year from 2026-03-01T12:00:00Z, which the
/// clock also starts at.
/// </summary>
public sealed class RenewalExemptionTests
{
    private const string DnsName = "www.example.test";
    private const string TemplateName = "AcmeWebServer";
    private const string OtherTemplateName = "AcmeWebServerLong";

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec(TemplateName))
            .WithSetting("Acme:RateLimiting:NewOrder:PermitLimit", "1");

    private static async Task<X509Certificate2> ObtainAsync(
        AcmeServerHarness harness,
        AcmeTestClient client,
        CancellationToken cancellationToken,
        string dnsName = DnsName)
    {
        using ECDsa key = CertificateSigningRequests.NewKey();

        return await client.ObtainCertificateAsync(harness, key, cancellationToken, dnsName);
    }

    /// <summary>"Reenroll All Certificate Holders": the revision moves on, and discovery sees it.</summary>
    private static async Task ReenrollAllCertificateHoldersAsync(AcmeServerHarness harness, CancellationToken cancellationToken)
    {
        harness.ActiveDirectory.Replace(new CertificateTemplateSpec(TemplateName) { MajorRevision = 101 });
        harness.Clock.Advance(TimeSpan.FromMinutes(5));
        await harness.RunAllCyclesAsync(cancellationToken);
    }

    private static Task<AcmeResponse> OrderReplacingAsync(AcmeTestClient client, string replaces) =>
        client.NewOrderAsync(
            $$"""{"identifiers":[{"type":"dns","value":"{{DnsName}}"}],"replaces":"{{replaces}}"}""",
            TestContext.Current.CancellationToken);

    [Fact]
    public async Task An_Order_replacing_a_certificate_inside_its_Renewal_Window_takes_no_permit()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        X509Certificate2 predecessor = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);
        await ReenrollAllCertificateHoldersAsync(harness, TestContext.Current.CancellationToken);

        // The Order that obtained the Predecessor Certificate already spent the window's one
        // permit, so an Order that was counted would be refused here.
        AcmeResponse renewal = await OrderReplacingAsync(client, AcmeTestClient.CertificateIdOf(predecessor));

        Assert.Equal(HttpStatusCode.Created, renewal.StatusCode);
        Assert.Equal(AcmeTestClient.CertificateIdOf(predecessor), RawJson.Text(renewal.Body, "replaces"));
    }

    [Fact]
    public async Task An_Order_replacing_a_certificate_outside_its_Renewal_Window_is_counted_like_any_other()
    {
        // Six weeks before a 2027-03-01T12:00:00Z expiry is when this template's window opens, so
        // a certificate issued moments ago is nowhere near it. The claim is perfectly valid; it
        // just earns no exemption, because this is a new Order dressed as a renewal. It adds a
        // name, since an Order for exactly the certificate's names is a renewal of a held
        // Identifier set and exempt on that ground (RenewalOfAHeldIdentifierSetTests).
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        X509Certificate2 predecessor = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);

        AcmeResponse early = await OrderReplacingWithAsync(client, AcmeTestClient.CertificateIdOf(predecessor), 1);

        Assert.Equal(HttpStatusCode.TooManyRequests, early.StatusCode);
        Assert.Contains("this Account", early.Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_truncated_certificate_earns_no_exemption_at_issuance_and_earns_it_inside_its_window_halfway_through_its_life()
    {
        // A four-week certificate from a template with a six-week Renewal Period. Its window lies
        // in the future, so a renewal placed straight away is counted, as any early renewal is;
        // inside its window, halfway through its life, the renewal is exempt like any other. The
        // renewal adds a name, so that only its claim can earn the exemption.
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.Lifetime = TimeSpan.FromDays(28);
        using AcmeTestClient client = new(harness);
        X509Certificate2 predecessor = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);

        AcmeResponse early = await OrderReplacingWithAsync(client, AcmeTestClient.CertificateIdOf(predecessor), 1);
        harness.Clock.Advance(TimeSpan.FromDays(14) + TimeSpan.FromHours(1));

        // The newOrder window of the first Order has long ended: this Order is counted and spends
        // the new window's one permit, so an Order that is counted is refused after it, and a
        // renewal that is placed was not counted.
        AcmeResponse other = await client.NewOrderAsync(
            """{"identifiers":[{"type":"dns","value":"other.example.test"}]}""",
            TestContext.Current.CancellationToken);
        AcmeResponse renewal = await OrderReplacingWithAsync(client, AcmeTestClient.CertificateIdOf(predecessor), 1);

        Assert.Equal(HttpStatusCode.TooManyRequests, early.StatusCode);
        Assert.Equal(HttpStatusCode.Created, other.StatusCode);
        Assert.Equal(HttpStatusCode.Created, renewal.StatusCode);
    }

    [Fact]
    public async Task The_Renewal_Window_ends_at_its_end_and_an_Order_placed_at_that_moment_is_counted()
    {
        // The truncated certificate's window is 2026-03-15T12:00:00Z to 18:00:00Z, the end itself
        // outside it, as the renewal information resource advises it. The renewal adds a name, so
        // that only its claim can earn the exemption.
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.Lifetime = TimeSpan.FromDays(28);
        using AcmeTestClient client = new(harness);
        X509Certificate2 predecessor = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromDays(14) + TimeSpan.FromHours(6));

        // The window of the Order that obtained the Predecessor Certificate has long ended, so
        // another Order spends the new window's one permit, and an Order that is counted is
        // refused after it.
        AcmeResponse other = await client.NewOrderAsync(
            """{"identifiers":[{"type":"dns","value":"other.example.test"}]}""",
            TestContext.Current.CancellationToken);
        AcmeResponse renewal = await OrderReplacingWithAsync(client, AcmeTestClient.CertificateIdOf(predecessor), 1);

        Assert.Equal(HttpStatusCode.Created, other.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, renewal.StatusCode);
    }

    [Fact]
    public async Task One_Predecessor_Certificate_buys_one_exemption()
    {
        // While the exempt Order is live, its Replacement Claim stands: RFC 9773 §5 lets one live
        // Order hold it, and this ACME Server answers a second with alreadyReplaced. Once it is
        // released, the certificate's record of the exemption bounds it (see the tests below).
        //
        // Room for two counted Orders, so that the second renewal is judged on its claim and not
        // simply refused for the window: the Order that obtained the Predecessor Certificate
        // spends the first permit, the first renewal is exempt and spends none, and the second
        // renewal spends the other — a refused claim earns no exemption — and then hears 409.
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec(TemplateName))
            .WithSetting("Acme:RateLimiting:NewOrder:PermitLimit", "2");
        using AcmeTestClient client = new(harness);
        X509Certificate2 predecessor = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);
        await ReenrollAllCertificateHoldersAsync(harness, TestContext.Current.CancellationToken);
        string certificateId = AcmeTestClient.CertificateIdOf(predecessor);

        AcmeResponse first = await OrderReplacingAsync(client, certificateId);

        // Another name makes it another Order; the same request again would be answered with the
        // first Order (ADR 0077) and never meet the claim.
        AcmeResponse second = await client.NewOrderAsync(
            $$"""{"identifiers":[{"type":"dns","value":"{{DnsName}}"},{"type":"dns","value":"other.example.test"}],"replaces":"{{certificateId}}"}""",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, first.StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, second.StatusCode);
        Assert.Contains("alreadyReplaced", second.Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_Order_replacing_a_certificate_inside_its_Renewal_Window_takes_nothing_from_the_Identifier_budget()
    {
        // The budget is as small as it may be and is spent to the last permit before the renewal,
        // which is placed all the same: renewals are bounded by the certificates that exist.
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec(TemplateName))
            .WithSetting("Acme:RateLimiting:NewOrderIdentifiers:PermitLimit", "100");
        using AcmeTestClient client = new(harness);
        X509Certificate2 predecessor = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);
        string names = string.Join(",", Enumerable.Range(0, 99).Select(i => $$"""{"type":"dns","value":"bulk{{i}}.example.test"}"""));
        AcmeResponse spendTheRest = await client.NewOrderAsync(
            $$"""{"identifiers":[{{names}}]}""",
            TestContext.Current.CancellationToken);
        await ReenrollAllCertificateHoldersAsync(harness, TestContext.Current.CancellationToken);

        AcmeResponse renewal = await OrderReplacingAsync(client, AcmeTestClient.CertificateIdOf(predecessor));

        Assert.Equal(HttpStatusCode.Created, spendTheRest.StatusCode);
        Assert.Equal(HttpStatusCode.Created, renewal.StatusCode);
    }

    [Fact]
    public async Task An_Order_whose_Replacement_Claim_is_refused_is_counted()
    {
        // A refused claim is not an exemption: the permit is taken on the way past, so naming a
        // certificate that is not ours is no cheaper than any other Order.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse unknown = await OrderReplacingAsync(client, "aaaa.bbbb");
        AcmeResponse next = await client.NewOrderAsync(
            $$"""{"identifiers":[{"type":"dns","value":"{{DnsName}}"}]}""",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, unknown.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, next.StatusCode);
    }

    [Fact]
    public async Task A_Certificate_Template_discovery_no_longer_knows_leaves_the_schedule_recorded_at_issuance_in_force()
    {
        // With no live template there is no Template Revision to compare, so the window stays
        // where issuance put it — six weeks before expiry — and this Order earns no exemption.
        // The renewal names a second Certificate Template as its profile, because deleting the
        // template the certificate came from leaves nothing to issue from otherwise. It adds a
        // name, so that only its claim can earn the exemption.
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority(
                "CONTOSO-ISSUING-CA",
                new CertificateTemplateSpec(TemplateName),
                new CertificateTemplateSpec(OtherTemplateName).ForRsa())
            .WithSetting("Acme:RateLimiting:NewOrder:PermitLimit", "1");
        using AcmeTestClient client = new(harness);
        X509Certificate2 predecessor = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);
        harness.ActiveDirectory.Delete(TemplateName);
        harness.Clock.Advance(TimeSpan.FromMinutes(5));
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AcmeResponse renewal = await client.NewOrderAsync(
            AcmeTestClient.OrderPayload(OtherTemplateName, AcmeTestClient.CertificateIdOf(predecessor), [("dns", DnsName), ("dns", "bulk0.example.test")]),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.TooManyRequests, renewal.StatusCode);
    }

    [Fact]
    public async Task An_Order_replacing_a_certificate_from_a_Superseded_Template_takes_no_permit()
    {
        // The exemption honours the window the client was advised, whichever signal opened it
        // (ADR 0062): moving a fleet onto a successor is as deliberate as a revision bump.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        X509Certificate2 predecessor = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);
        harness.ActiveDirectory.Publish("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer2") { SupersededTemplates = [TemplateName] });
        harness.Clock.Advance(TimeSpan.FromMinutes(5));
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AcmeResponse renewal = await OrderReplacingAsync(client, AcmeTestClient.CertificateIdOf(predecessor));

        Assert.Equal(HttpStatusCode.Created, renewal.StatusCode);
    }

    [Fact]
    public async Task An_Order_replacing_a_certificate_whose_exempt_Order_was_given_up_takes_a_newOrder_permit()
    {
        // Deactivating an Authorization makes the exempt Order invalid, which releases its
        // Replacement Claim (RFC 9773 §5), so the next Order naming the same certificate is
        // placed. It is not exempt: the certificate has granted its one exemption. Room for two
        // counted Orders: the one that obtained the Predecessor Certificate spends the first, the
        // second Order replacing it spends the other, and the third hears rateLimited.
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec(TemplateName))
            .WithSetting("Acme:RateLimiting:NewOrder:PermitLimit", "2");
        using AcmeTestClient client = new(harness);
        X509Certificate2 predecessor = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);
        await ReenrollAllCertificateHoldersAsync(harness, TestContext.Current.CancellationToken);
        string certificateId = AcmeTestClient.CertificateIdOf(predecessor);

        AcmeResponse exempt = await OrderReplacingAsync(client, certificateId);
        await GiveUpAsync(client, exempt);
        AcmeResponse counted = await OrderReplacingAsync(client, certificateId);
        await GiveUpAsync(client, counted);
        AcmeResponse refused = await OrderReplacingAsync(client, certificateId);

        Assert.Equal(HttpStatusCode.Created, exempt.StatusCode);
        Assert.Equal(HttpStatusCode.Created, counted.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.Contains("rateLimited", refused.Body, StringComparison.Ordinal);
        Assert.Contains("this Account", refused.Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_Order_replacing_a_certificate_whose_exempt_Order_was_given_up_takes_Identifier_permits()
    {
        // The same loop with a hundred names an Order: the exempt one takes nothing from the
        // budget, every later one is counted against it. The certificate's one name took the
        // first permit, the second Order takes the remaining 99, and the third is refused.
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec(TemplateName))
            .WithSetting("Acme:RateLimiting:NewOrderIdentifiers:PermitLimit", "100");
        using AcmeTestClient client = new(harness);
        X509Certificate2 predecessor = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);
        await ReenrollAllCertificateHoldersAsync(harness, TestContext.Current.CancellationToken);
        string certificateId = AcmeTestClient.CertificateIdOf(predecessor);

        AcmeResponse exempt = await OrderReplacingWithAsync(client, certificateId, 99);
        await GiveUpAsync(client, exempt);
        AcmeResponse counted = await OrderReplacingWithAsync(client, certificateId, 98);
        await GiveUpAsync(client, counted);
        AcmeResponse refused = await OrderReplacingAsync(client, certificateId);

        Assert.Equal(HttpStatusCode.Created, exempt.StatusCode);
        Assert.Equal(HttpStatusCode.Created, counted.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.Contains("rateLimited", refused.Body, StringComparison.Ordinal);
        Assert.Contains("this address", refused.Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_Order_replacing_a_certificate_whose_exempt_Order_was_given_up_meets_the_duplicate_certificate_limit()
    {
        // The certificate the duplicate certificate limit has counted five times already is no
        // reason to refuse its renewal, but only the one exempt Order is spared the check.
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec(TemplateName))
            .WithSetting("Acme:RateLimiting:DuplicateCertificate:Count", "1");
        using AcmeTestClient client = new(harness);
        X509Certificate2 predecessor = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);
        await ReenrollAllCertificateHoldersAsync(harness, TestContext.Current.CancellationToken);
        string certificateId = AcmeTestClient.CertificateIdOf(predecessor);

        AcmeResponse exempt = await OrderReplacingAsync(client, certificateId);
        await GiveUpAsync(client, exempt);
        AcmeResponse refused = await OrderReplacingAsync(client, certificateId);

        Assert.Equal(HttpStatusCode.Created, exempt.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.Contains("every Account", refused.Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Of_two_Orders_racing_for_one_certificate_s_exemption_the_one_that_loses_is_counted()
    {
        // Another Order is granted the exemption after this one read the Predecessor Certificate's
        // record and before it is saved, the way a second request placed at the same moment on
        // another node would be. Both pass the Replacement Claim, which RFC 9773 §5 leaves to a
        // read; the exemption is written conditionally with the Order, so this one is placed as any
        // other, and with the window's one permit spent on the Predecessor Certificate it is refused.
        ExemptionGrantedMeanwhile meanwhile = new();
        using AcmeServerHarness harness = Harness()
            .WithSetting("Logging:LogLevel:Default", "Information")
            .WithDatabaseInterceptor(meanwhile);
        meanwhile.Harness = harness;
        using AcmeTestClient client = new(harness);
        X509Certificate2 predecessor = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);
        await ReenrollAllCertificateHoldersAsync(harness, TestContext.Current.CancellationToken);
        meanwhile.Armed = true;

        AcmeResponse lost = await OrderReplacingAsync(client, AcmeTestClient.CertificateIdOf(predecessor));

        Assert.NotNull(meanwhile.GrantedAtUtc);
        Assert.Single(harness.Log.Entries, entry => entry.Message.Contains("another Order was granted the certificate's Renewal Exemption first", StringComparison.Ordinal));
        Assert.Equal(HttpStatusCode.TooManyRequests, lost.StatusCode);
        Assert.Contains("this Account", lost.Body, StringComparison.Ordinal);
        Assert.Equal(meanwhile.GrantedAtUtc, (await RecordOfAsync(harness, predecessor)).RenewalExemptionGrantedAtUtc);
    }

    [Fact]
    public async Task An_Order_that_loses_the_race_for_an_exemption_is_placed_when_a_permit_remains_and_spends_it()
    {
        ExemptionGrantedMeanwhile meanwhile = new();
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec(TemplateName))
            .WithSetting("Acme:RateLimiting:NewOrder:PermitLimit", "2")
            .WithSetting("Logging:LogLevel:Default", "Information")
            .WithDatabaseInterceptor(meanwhile);
        meanwhile.Harness = harness;
        using AcmeTestClient client = new(harness);
        X509Certificate2 predecessor = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);
        await ReenrollAllCertificateHoldersAsync(harness, TestContext.Current.CancellationToken);
        meanwhile.Armed = true;

        AcmeResponse placed = await OrderReplacingAsync(client, AcmeTestClient.CertificateIdOf(predecessor));
        AcmeResponse next = await client.NewOrderAsync(
            """{"identifiers":[{"type":"dns","value":"other.example.test"}]}""",
            TestContext.Current.CancellationToken);

        Assert.Single(harness.Log.Entries, entry => entry.Message.Contains("another Order was granted the certificate's Renewal Exemption first", StringComparison.Ordinal));
        Assert.Equal(HttpStatusCode.Created, placed.StatusCode);
        Assert.Equal(AcmeTestClient.CertificateIdOf(predecessor), RawJson.Text(placed.Body, "replaces"));
        Assert.Equal(HttpStatusCode.TooManyRequests, next.StatusCode);
    }

    [Fact]
    public async Task An_Order_that_loses_the_race_for_an_exemption_meets_the_duplicate_certificate_limit_when_a_permit_remains()
    {
        // Counted after all means counted in full: the permit is taken, and the duplicate
        // certificate limit the exemption would have spared it is asked as well (ADR 0076). The
        // Predecessor Certificate is the one certificate the limit allows for these names.
        ExemptionGrantedMeanwhile meanwhile = new();
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec(TemplateName))
            .WithSetting("Acme:RateLimiting:NewOrder:PermitLimit", "2")
            .WithSetting("Acme:RateLimiting:DuplicateCertificate:Count", "1")
            .WithDatabaseInterceptor(meanwhile);
        meanwhile.Harness = harness;
        using AcmeTestClient client = new(harness);
        X509Certificate2 predecessor = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);
        await ReenrollAllCertificateHoldersAsync(harness, TestContext.Current.CancellationToken);
        meanwhile.Armed = true;

        AcmeResponse lost = await OrderReplacingAsync(client, AcmeTestClient.CertificateIdOf(predecessor));

        Assert.NotNull(meanwhile.GrantedAtUtc);
        Assert.Equal(HttpStatusCode.TooManyRequests, lost.StatusCode);
        Assert.Contains("every Account", lost.Body, StringComparison.Ordinal);
        Assert.Single(harness.AuditSink.Of(AuditEvents.DuplicateCertificateRefused));
    }

    [Fact]
    public async Task An_Order_that_loses_the_race_for_an_exemption_with_no_permit_left_is_refused_by_the_newOrder_limit_before_the_duplicate_certificate_limit_is_asked()
    {
        // The same order of checks as for any Order: the newOrder limit first, so that a client
        // looping on a refused Order cannot mint duplicate certificate Audit Events faster than
        // that limit allows (ADR 0076).
        ExemptionGrantedMeanwhile meanwhile = new();
        using AcmeServerHarness harness = Harness()
            .WithSetting("Acme:RateLimiting:DuplicateCertificate:Count", "1")
            .WithDatabaseInterceptor(meanwhile);
        meanwhile.Harness = harness;
        using AcmeTestClient client = new(harness);
        X509Certificate2 predecessor = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);
        await ReenrollAllCertificateHoldersAsync(harness, TestContext.Current.CancellationToken);
        meanwhile.Armed = true;

        AcmeResponse lost = await OrderReplacingAsync(client, AcmeTestClient.CertificateIdOf(predecessor));

        Assert.NotNull(meanwhile.GrantedAtUtc);
        Assert.Equal(HttpStatusCode.TooManyRequests, lost.StatusCode);
        Assert.Contains("this Account", lost.Body, StringComparison.Ordinal);
        Assert.Empty(harness.AuditSink.Of(AuditEvents.DuplicateCertificateRefused));
    }

    [Fact]
    public async Task The_exempt_Order_s_moment_is_kept_on_the_Predecessor_Certificate_s_record()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        X509Certificate2 predecessor = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);
        await ReenrollAllCertificateHoldersAsync(harness, TestContext.Current.CancellationToken);
        DateTime placedAt = harness.Clock.GetUtcNow().UtcDateTime;

        AcmeResponse renewal = await OrderReplacingAsync(client, AcmeTestClient.CertificateIdOf(predecessor));

        Assert.Equal(HttpStatusCode.Created, renewal.StatusCode);
        Assert.Equal(placedAt, (await RecordOfAsync(harness, predecessor)).RenewalExemptionGrantedAtUtc);
    }

    private static Task<AcmeResponse> OrderReplacingWithAsync(AcmeTestClient client, string replaces, int otherNames)
    {
        string others = string.Concat(Enumerable.Range(0, otherNames).Select(i => $$""",{"type":"dns","value":"bulk{{i}}.example.test"}"""));

        return client.NewOrderAsync(
            $$"""{"identifiers":[{"type":"dns","value":"{{DnsName}}"}{{others}}],"replaces":"{{replaces}}"}""",
            TestContext.Current.CancellationToken);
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
    /// when the Replacement Claim is asked about: after the request has read the Predecessor
    /// Certificate's record and before it saves its Order, where another Order placed at the same
    /// moment would get there first.
    /// </summary>
    private sealed class ExemptionGrantedMeanwhile : DbCommandInterceptor
    {
        public AcmeServerHarness? Harness { get; set; }

        public bool Armed { get; set; }

        /// <summary>The moment written, once it has been.</summary>
        public DateTime? GrantedAtUtc { get; private set; }

        public override async ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default)
        {
            if (Armed
                && GrantedAtUtc is null
                && command.CommandText.Contains("Replaces", StringComparison.Ordinal)
                && command.CommandText.Contains("EXISTS", StringComparison.Ordinal))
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
