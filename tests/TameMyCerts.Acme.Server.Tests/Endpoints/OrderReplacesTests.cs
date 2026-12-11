using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// The Replacement Claim an Order carries in <c>replaces</c> (RFC 9773 §5, ADR 0046): what is
/// reflected, what is refused, and what issuing the replacement does to the Predecessor
/// Certificate. The Certification Authority is faked at the port; it issues for a year from
/// 2026-03-01T12:00:00Z, which the clock also starts at.
/// </summary>
public sealed class OrderReplacesTests
{
    private const string DnsName = "www.example.test";
    private const string OtherDnsName = "api.example.test";
    private const string TemplateName = "AcmeWebServer";
    private const string RenewalInformationUrl = AcmeServerHarness.BaseUrl + "/acme/renewal-info/";

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec(TemplateName));

    private static async Task<X509Certificate2> ObtainAsync(
        AcmeServerHarness harness,
        AcmeTestClient client,
        CancellationToken cancellationToken,
        string dnsName = DnsName)
    {
        using ECDsa key = CertificateSigningRequests.NewKey();

        return await client.ObtainCertificateAsync(harness, key, cancellationToken, dnsName);
    }

    /// <summary>Places an Order naming a Predecessor Certificate, without driving it any further.</summary>
    private static Task<AcmeResponse> OrderReplacingAsync(
        AcmeTestClient client,
        string replaces,
        CancellationToken cancellationToken,
        string dnsName = DnsName) =>
        client.NewOrderAsync(
            $$"""{"identifiers":[{"type":"dns","value":"{{dnsName}}"}],"replaces":{{System.Text.Json.JsonSerializer.Serialize(replaces)}}}""",
            cancellationToken);

    [Fact]
    public async Task Reflects_the_Predecessor_Certificate_an_Order_names_and_goes_on_reflecting_it()
    {
        // RFC 9773 §5 requires the field be reflected in the response "and in subsequent requests
        // for the corresponding Order object", so the later read matters as much as the first.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        X509Certificate2 predecessor = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);
        string certificateId = AcmeTestClient.CertificateIdOf(predecessor);

        AcmeResponse placed = await OrderReplacingAsync(client, certificateId, TestContext.Current.CancellationToken);
        AcmeResponse read = await client.PostAsync(placed.Location!, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, placed.StatusCode);
        Assert.Equal(certificateId, RawJson.Text(placed.Body, "replaces"));
        Assert.Equal(HttpStatusCode.OK, read.StatusCode);
        Assert.Equal(certificateId, RawJson.Text(read.Body, "replaces"));
    }

    [Fact]
    public async Task An_Order_that_names_no_Predecessor_Certificate_carries_no_replaces_member()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse placed = await client.NewOrderAsync(
            $$"""{"identifiers":[{"type":"dns","value":"{{DnsName}}"}]}""",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, placed.StatusCode);
        Assert.DoesNotContain("replaces", placed.Body, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("not-an-identifier")]
    [InlineData("AQID.AQID.AQID")]
    [InlineData("AQID.")]
    [InlineData(".AQID")]
    [InlineData("AQID=.AQID")]
    [InlineData("!!!.AQID")]
    [InlineData("AQ ID.AQID")]
    [InlineData(" AQID.AQID")]
    [InlineData("AQID.AQID\n")]
    [InlineData("AQ\tID.AQID")]
    [InlineData("AQID.AQ ID")]
    public async Task A_replaces_field_that_is_not_a_certificate_identifier_is_malformed(string replaces)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse refused = await OrderReplacingAsync(client, replaces, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal("application/problem+json", refused.ContentType);
        Assert.Equal("urn:ietf:params:acme:error:malformed", RawJson.Text(refused.Body, "type"));
        Assert.Contains("RFC 9773", RawJson.Text(refused.Body, "detail"), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("104dRGGOrrdTlapR4EIAqxNlZ8I.YKvwu_LejJA")]
    [InlineData("aIPzCAT2FNkvQZr0amszPZbFxX4.YrtY57Z9Vf8")]
    public async Task An_identifier_a_real_client_put_on_the_wire_is_one_this_ACME_Server_reads(string certificateId)
    {
        // Taken from an interoperability run: the first is what acme.sh sent in replaces, the
        // second what the suite derived from a certificate lego obtained. Both exercise what the
        // unit tests cannot invent — base64url's own alphabet, '-' and '_' where base64 has '+'
        // and '/', which a parser that reached for the wrong decoder would reject. The Order is
        // refused for naming a certificate this server never issued, and that refusal is the proof
        // the value parsed: an unparseable one is 400, not 404.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse refused = await OrderReplacingAsync(client, certificateId, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, refused.StatusCode);
        Assert.Equal("urn:ietf:params:acme:error:malformed", RawJson.Text(refused.Body, "type"));
        Assert.Contains("no record of issuing", RawJson.Text(refused.Body, "detail"), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_replaces_field_longer_than_a_certificate_identifier_could_be_is_malformed()
    {
        // Refused on its length before anything is decoded: nothing this long could name a
        // certificate this ACME Server issued, and the row does not hold it either.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        string tooLong = new string('A', Order.MaximumReplacesLength) + "." + new string('A', Order.MaximumReplacesLength);

        AcmeResponse refused = await OrderReplacingAsync(client, tooLong, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal("urn:ietf:params:acme:error:malformed", RawJson.Text(refused.Body, "type"));
    }

    [Fact]
    public async Task A_Predecessor_Certificate_this_ACME_Server_has_no_record_of_is_refused_as_the_renewal_information_resource_refuses_it()
    {
        // One certificate, one answer from both resources: 404 with malformed, which is also
        // Boulder's shape, so a client meets what it was built against (ADR 0046).
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        const string unknown = "AQIDBA.BQYHCA";

        AcmeResponse refused = await OrderReplacingAsync(client, unknown, TestContext.Current.CancellationToken);
        AcmeResponse advice = await client.GetAsync(RenewalInformationUrl + unknown, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, refused.StatusCode);
        Assert.Equal("urn:ietf:params:acme:error:malformed", RawJson.Text(refused.Body, "type"));
        Assert.Equal(
            "The replaces field names a certificate this ACME Server holds no record of issuing, so it cannot be replaced here. " +
            "Place the Order without a replaces field.",
            RawJson.Text(refused.Body, "detail"));
        Assert.Equal(HttpStatusCode.NotFound, advice.StatusCode);
        Assert.Equal("urn:ietf:params:acme:error:malformed", RawJson.Text(advice.Body, "type"));
    }

    [Fact]
    public async Task A_Predecessor_Certificate_another_Account_ordered_is_unauthorized()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient owner = new(harness);
        X509Certificate2 predecessor = await ObtainAsync(harness, owner, TestContext.Current.CancellationToken);
        using AcmeTestClient stranger = new(harness);
        await stranger.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse refused = await OrderReplacingAsync(
            stranger,
            AcmeTestClient.CertificateIdOf(predecessor),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Equal("urn:ietf:params:acme:error:unauthorized", RawJson.Text(refused.Body, "type"));
        Assert.Equal(
            "The replaces field names a certificate another Account ordered; only the Account that ordered a certificate may replace it.",
            RawJson.Text(refused.Body, "detail"));
    }

    [Fact]
    public async Task A_Predecessor_Certificate_covering_none_of_the_Orders_names_is_malformed()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        X509Certificate2 predecessor = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);

        AcmeResponse refused = await OrderReplacingAsync(
            client,
            AcmeTestClient.CertificateIdOf(predecessor),
            TestContext.Current.CancellationToken,
            OtherDnsName);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal("urn:ietf:params:acme:error:malformed", RawJson.Text(refused.Body, "type"));
        Assert.Equal(
            "The replaces field names a certificate that covers none of the names this Order is for; an Order may only " +
            "replace a certificate it shares at least one name with.",
            RawJson.Text(refused.Body, "detail"));
    }

    [Fact]
    public async Task A_Predecessor_Certificate_an_Order_already_claims_is_alreadyReplaced()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        X509Certificate2 predecessor = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);
        string certificateId = AcmeTestClient.CertificateIdOf(predecessor);
        AcmeResponse first = await OrderReplacingAsync(client, certificateId, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Created, first.StatusCode);

        // A second name makes it another Order: the same request again would be answered with the
        // first Order (ADR 0077) and never meet the claim.
        AcmeResponse second = await client.NewOrderAsync(
            $$"""{"identifiers":[{"type":"dns","value":"{{DnsName}}"},{"type":"dns","value":"other.example.test"}],"replaces":"{{certificateId}}"}""",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Conflict, second.StatusCode);
        Assert.Equal("urn:ietf:params:acme:error:alreadyReplaced", RawJson.Text(second.Body, "type"));
        Assert.Equal(
            "The replaces field names a certificate another Order is already replacing. Wait for that Order to be issued or " +
            "to expire, or place this one without a replaces field.",
            RawJson.Text(second.Body, "detail"));
    }

    [Fact]
    public async Task A_Replacement_Claim_is_released_when_the_Order_holding_it_becomes_invalid()
    {
        // RFC 9773 §5 gives the claim to an Order "that is not invalid", so an Order the client
        // walked away from must not hold a certificate hostage for the rest of its life.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        X509Certificate2 predecessor = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);
        string certificateId = AcmeTestClient.CertificateIdOf(predecessor);
        await OrderReplacingAsync(client, certificateId, TestContext.Current.CancellationToken);

        harness.Clock.Advance(Order.Lifetime + TimeSpan.FromMinutes(1));
        AcmeResponse again = await OrderReplacingAsync(client, certificateId, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, again.StatusCode);
        Assert.Equal(certificateId, RawJson.Text(again.Body, "replaces"));
    }

    [Fact]
    public async Task A_Predecessor_Certificate_that_has_been_replaced_stays_replaced_once_the_Order_that_replaced_it_is_gone()
    {
        // The durable half of ADR 0046: an Order is swept a fortnight after it is placed, and the
        // certificate must not become replaceable again when it goes.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        X509Certificate2 predecessor = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);
        string certificateId = AcmeTestClient.CertificateIdOf(predecessor);
        using ECDsa key = CertificateSigningRequests.NewKey();
        AcmeResponse replacement = await client.MakeReadyReplacingAsync(
            harness,
            certificateId,
            TestContext.Current.CancellationToken,
            ("dns", DnsName));
        AcmeResponse finalized = await client.FinalizeAsync(
            replacement,
            CertificateSigningRequests.WithoutSubject(key, [DnsName]),
            TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);

        harness.Clock.Advance(Order.Lifetime + Order.RetentionAfterExpiry + TimeSpan.FromDays(1));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse refused = await OrderReplacingAsync(client, certificateId, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Conflict, refused.StatusCode);
        Assert.Equal("urn:ietf:params:acme:error:alreadyReplaced", RawJson.Text(refused.Body, "type"));
        Assert.Contains("has already been replaced", RawJson.Text(refused.Body, "detail"), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Issuing_the_replacement_puts_the_Predecessor_Certificates_Renewal_Window_in_the_past_and_names_it_in_the_Audit_Event()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        X509Certificate2 predecessor = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);
        string certificateId = AcmeTestClient.CertificateIdOf(predecessor);
        harness.Clock.Advance(TimeSpan.FromDays(10));
        using ECDsa key = CertificateSigningRequests.NewKey();
        AcmeResponse replacement = await client.MakeReadyReplacingAsync(
            harness,
            certificateId,
            TestContext.Current.CancellationToken,
            ("dns", DnsName));
        await client.FinalizeAsync(
            replacement,
            CertificateSigningRequests.WithoutSubject(key, [DnsName]),
            TestContext.Current.CancellationToken);

        AcmeResponse advice = await client.GetAsync(RenewalInformationUrl + certificateId, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, advice.StatusCode);
        Assert.Equal(
            """{"suggestedWindow":{"start":"2026-03-11T06:00:00Z","end":"2026-03-11T12:00:00Z"}}""",
            advice.Body);
        AuditEvent issued = harness.AuditSink.Written.Last(written => written.Id == AuditEvents.CertificateIssued.Id);
        Assert.Equal(predecessor.SerialNumber, issued.Field(AuditFieldNames.PredecessorCertificateSerialNumber));
        Assert.Equal(IssuedCertificate.IssuerKeyIdentifierOf(predecessor), issued.Field(AuditFieldNames.PredecessorIssuerKeyIdentifier));
    }

    [Fact]
    public async Task Issuing_the_replacement_never_revokes_the_Predecessor_Certificate()
    {
        // ADR 0047: a replaced certificate stays valid until it expires. Revocation is permanent,
        // so a change that revoked on replacement must fail here, not surprise an administrator.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        X509Certificate2 predecessor = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);
        string certificateId = AcmeTestClient.CertificateIdOf(predecessor);
        using ECDsa key = CertificateSigningRequests.NewKey();
        AcmeResponse replacement = await client.MakeReadyReplacingAsync(
            harness,
            certificateId,
            TestContext.Current.CancellationToken,
            ("dns", DnsName));

        AcmeResponse finalized = await client.FinalizeAsync(
            replacement,
            CertificateSigningRequests.WithoutSubject(key, [DnsName]),
            TestContext.Current.CancellationToken);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);
        Assert.Empty(harness.AuditSink.Of(AuditEvents.CertificateRevoked));
        Assert.Empty(harness.AuditSink.Of(AuditEvents.RevocationRefused));
    }

    [Fact]
    public async Task An_Order_that_named_no_Predecessor_Certificate_leaves_the_Audit_Events_predecessor_fields_empty()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        await ObtainAsync(harness, client, TestContext.Current.CancellationToken);

        AuditEvent issued = harness.AuditSink.Written.Last(written => written.Id == AuditEvents.CertificateIssued.Id);
        Assert.Equal("", issued.Field(AuditFieldNames.PredecessorCertificateSerialNumber));
        Assert.Equal("", issued.Field(AuditFieldNames.PredecessorIssuerKeyIdentifier));
    }

    [Fact]
    public async Task A_certificate_for_several_names_is_replaceable_by_an_Order_naming_any_one_of_them()
    {
        // RFC 9773 §5 asks that the two "share at least one identifier" and leaves anything
        // stricter to server policy, so a multi-SAN certificate narrowed to one of its names on
        // renewal is a replacement.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 predecessor = await client.ObtainCertificateAsync(
            harness,
            key,
            TestContext.Current.CancellationToken,
            DnsName,
            OtherDnsName,
            "mail.example.test");

        AcmeResponse placed = await OrderReplacingAsync(
            client,
            AcmeTestClient.CertificateIdOf(predecessor),
            TestContext.Current.CancellationToken,
            OtherDnsName);

        Assert.Equal(HttpStatusCode.Created, placed.StatusCode);
    }

    [Fact]
    public async Task An_Order_for_several_names_may_replace_a_certificate_that_shares_only_one()
    {
        // The other direction: a deployment adding names to a certificate is renewing it, not
        // placing an unrelated Order.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        X509Certificate2 predecessor = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);

        AcmeResponse placed = await client.NewOrderAsync(
            $$"""{"identifiers":[{"type":"dns","value":"{{OtherDnsName}}"},{"type":"dns","value":"{{DnsName}}"},{"type":"ip","value":"192.0.2.10"}],"replaces":"{{AcmeTestClient.CertificateIdOf(predecessor)}}"}""",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, placed.StatusCode);
    }

    [Fact]
    public async Task A_wildcard_covers_a_name_for_TLS_but_is_not_the_same_Identifier_so_it_cannot_be_narrowed_by_a_replacement()
    {
        // Deliberate, and stricter than Boulder, which reads the certificate's own names with Go's
        // VerifyHostname and so matches www.example.test against a *.example.test SAN — a side
        // effect of that helper rather than a policy it chose, and one no test of its own covers.
        // The Identifiers an Order was placed for are what this ACME Server records and compares
        // (ADR 0046), and a wildcard is not the same Identifier as a name under it: it has its own
        // Authorization, named for the base domain, that only dns-01 can satisfy. Narrowing a
        // wildcard means an Order without a replaces field.
        using AcmeServerHarness harness = Harness();
        harness.DnsResolver.WithZone("example.test", "ns1.example.test", IPAddress.Parse("192.0.2.53"));
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse wildcardOrder = await client.MakeReadyAsync(
            harness,
            TestContext.Current.CancellationToken,
            ("dns", "*.example.test"));
        AcmeResponse finalized = await client.FinalizeAsync(
            wildcardOrder,
            CertificateSigningRequests.WithoutSubject(key, ["*.example.test"]),
            TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        X509Certificate2 predecessor = harness.CertificationAuthorityClient.Issued[^1];

        AcmeResponse refused = await OrderReplacingAsync(
            client,
            AcmeTestClient.CertificateIdOf(predecessor),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal("urn:ietf:params:acme:error:malformed", RawJson.Text(refused.Body, "type"));
    }
}
