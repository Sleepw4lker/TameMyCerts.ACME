using System.Net;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// A client proves control by publishing a TXT record, and can obtain a wildcard certificate.
/// The record is read from the zone's authoritative name servers (ADR 0007), so that Validation
/// succeeds as soon as they hold it rather than once every cache in between has expired.
/// </summary>
public sealed class DnsValidationTests
{
    private const string Zone = "example.test";

    private static readonly IPAddress s_nameServer = IPAddress.Parse("192.0.2.53");

    private static AcmeServerHarness Harness()
    {
        AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));
        harness.DnsResolver.WithZone(Zone, "ns1.example.test", s_nameServer);

        return harness;
    }

    [Fact]
    public async Task A_wildcard_Identifier_is_accepted_and_its_Authorization_offers_DNS_validation_only()
    {
        // RFC 8555 §7.1.4: the Order names *.example.test; its Authorization names example.test
        // and says it is for a wildcard. lego derives the record name from the latter.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse order = await client.NewOrderAsync(
            """{"identifiers":[{"type":"dns","value":"*.example.test"}]}""",
            TestContext.Current.CancellationToken);
        string authorizationUrl = RawJson.Strings(order.Body, "authorizations").Single();
        AcmeResponse authorization = await client.PostAsync(authorizationUrl, "", TestContext.Current.CancellationToken);
        AcmeChallenge challenge = AcmeTestClient.ChallengeOf(authorization.Body, "dns-01");

        Assert.Equal(HttpStatusCode.Created, order.StatusCode);
        Assert.Contains("""
            "identifiers":[{"type":"dns","value":"*.example.test"}]
            """.Trim(), order.Body);
        Assert.Equal(
            $$"""{"identifier":{"type":"dns","value":"example.test"},"status":"pending","expires":"2026-03-01T14:00:00Z","challenges":[{"type":"dns-01","url":"{{challenge.Url}}","status":"pending","token":"{{challenge.Token}}"}],"wildcard":true}""",
            authorization.Body);
    }

    [Fact]
    public async Task A_DNS_name_is_offered_DNS_validation_beside_HTTP_and_TLS()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse order = await client.NewOrderAsync(
            """{"identifiers":[{"type":"dns","value":"www.example.test"}]}""",
            TestContext.Current.CancellationToken);
        AcmeResponse authorization = await client.PostAsync(
            RawJson.Strings(order.Body, "authorizations").Single(),
            "",
            TestContext.Current.CancellationToken);

        Assert.Equal(["dns-01", "http-01", "tls-alpn-01"], AcmeTestClient.ChallengeTypesOf(authorization.Body));
        Assert.DoesNotContain("wildcard", authorization.Body);
    }

    [Fact]
    public async Task DNS_validation_is_never_offered_for_an_IP_Identifier()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse order = await client.NewOrderAsync(
            """{"identifiers":[{"type":"ip","value":"192.0.2.10"}]}""",
            TestContext.Current.CancellationToken);
        AcmeResponse authorization = await client.PostAsync(
            RawJson.Strings(order.Body, "authorizations").Single(),
            "",
            TestContext.Current.CancellationToken);

        // RFC 8738 §7 forbids dns-01 for an IP Identifier; §4 allows the other two.
        Assert.Equal(["http-01", "tls-alpn-01"], AcmeTestClient.ChallengeTypesOf(authorization.Body));
    }

    [Fact]
    public async Task A_client_proves_control_of_a_wildcard_by_publishing_a_TXT_record_and_the_Order_reaches_ready()
    {
        // The record is read from the zone's authoritative server and never through the host's
        // resolvers; a record left behind by an earlier Order does not get in the way.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge challenge = await client.StartDnsChallengeAsync("*.example.test", TestContext.Current.CancellationToken);
        harness.DnsResolver.Publish(s_nameServer, new DnsRecord("_acme-challenge.example.test", DnsRecordType.Txt, "left-behind-by-an-earlier-order"));
        client.PublishTextRecord(harness, s_nameServer, "_acme-challenge.example.test", challenge);

        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse validated = await client.PostAsync(challenge.Url, "", TestContext.Current.CancellationToken);
        AcmeResponse ready = await client.PostAsync(challenge.OrderUrl!, "", TestContext.Current.CancellationToken);

        Assert.Equal(
            $$"""{"type":"dns-01","url":"{{challenge.Url}}","status":"valid","token":"{{challenge.Token}}","validated":"2026-03-01T12:00:00Z"}""",
            validated.Body);
        Assert.StartsWith("""{"status":"ready","expires":"2026-03-08T12:00:00Z","identifiers":[{"type":"dns","value":"*.example.test"}]""", ready.Body);
        DnsQuery textQuery = Assert.Single(harness.DnsResolver.Queries, query => query.Type is DnsRecordType.Txt);
        Assert.Equal(new DnsQuery(s_nameServer, "_acme-challenge.example.test", DnsRecordType.Txt), textQuery);
    }

    [Fact]
    public async Task A_name_and_its_wildcard_in_one_Order_are_two_Authorizations_proved_by_two_records_at_one_name()
    {
        // certbot's usual wildcard request asks for example.test and *.example.test together.
        // Both Authorizations name example.test, one of them for the wildcard, and both records
        // go to _acme-challenge.example.test; each Challenge finds its own among them.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.NewOrderAsync(
            """{"identifiers":[{"type":"dns","value":"example.test"},{"type":"dns","value":"*.example.test"}]}""",
            TestContext.Current.CancellationToken);
        List<string> authorizationBodies = [];
        List<AcmeChallenge> challenges = [];

        foreach (string authorizationUrl in RawJson.Strings(order.Body, "authorizations"))
        {
            AcmeResponse authorization = await client.PostAsync(authorizationUrl, "", TestContext.Current.CancellationToken);
            AcmeChallenge challenge = AcmeTestClient.ChallengeOf(authorization.Body, "dns-01");
            authorizationBodies.Add(authorization.Body);
            challenges.Add(challenge);
            client.PublishTextRecord(harness, s_nameServer, "_acme-challenge.example.test", challenge);
            await client.PostAsync(challenge.Url, "{}", TestContext.Current.CancellationToken);
        }

        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse ready = await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken);

        Assert.Equal(2, challenges.Select(challenge => challenge.Token).Distinct().Count());
        Assert.All(authorizationBodies, body => Assert.StartsWith("""{"identifier":{"type":"dns","value":"example.test"},"status":"pending",""", body));
        Assert.Single(authorizationBodies, body => body.EndsWith("""],"wildcard":true}""", StringComparison.Ordinal));
        Assert.Single(authorizationBodies, body => body.EndsWith("""}]}""", StringComparison.Ordinal));
        Assert.StartsWith("""{"status":"ready","expires":"2026-03-08T12:00:00Z","identifiers":[{"type":"dns","value":"*.example.test"},{"type":"dns","value":"example.test"}]""", ready.Body);
    }

    [Fact]
    public async Task Validation_follows_a_CNAME_from_the_challenge_name_into_a_delegated_zone()
    {
        // The server owner delegates _acme-challenge.www.example.test to a zone built for ACME
        // records, as every target client documents. The record is read from that zone's server.
        var delegatedNameServer = IPAddress.Parse("192.0.2.54");
        using AcmeServerHarness harness = Harness();
        harness.DnsResolver.WithZone("acme-dns.example", "ns1.acme-dns.example", delegatedNameServer);
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge challenge = await client.StartDnsChallengeAsync("www.example.test", TestContext.Current.CancellationToken);
        harness.DnsResolver.Publish(s_nameServer, new DnsRecord("_acme-challenge.www.example.test", DnsRecordType.Cname, "www.example.test.acme-dns.example."));
        client.PublishTextRecord(harness, delegatedNameServer, "www.example.test.acme-dns.example", challenge);

        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse ready = await client.PostAsync(challenge.OrderUrl!, "", TestContext.Current.CancellationToken);

        Assert.StartsWith("""{"status":"ready",""", ready.Body);
        Assert.Equal(
            [
                new DnsQuery(s_nameServer, "_acme-challenge.www.example.test", DnsRecordType.Txt),
                new DnsQuery(delegatedNameServer, "www.example.test.acme-dns.example", DnsRecordType.Txt),
            ],
            harness.DnsResolver.Queries.Where(query => query.Type is DnsRecordType.Txt));
    }

    [Fact]
    public async Task A_record_that_is_not_the_one_expected_fails_the_Challenge_saying_where_it_looked()
    {
        using AcmeServerHarness harness = Harness().WithList("Acme:Validation:RetryDelays");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge challenge = await client.StartDnsChallengeAsync("www.example.test", TestContext.Current.CancellationToken);
        harness.DnsResolver.Publish(s_nameServer, new DnsRecord("_acme-challenge.www.example.test", DnsRecordType.Txt, "somebody-else-s-record"));

        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse failed = await client.PostAsync(challenge.Url, "", TestContext.Current.CancellationToken);
        AcmeResponse authorization = await client.PostAsync(challenge.AuthorizationUrl!, "", TestContext.Current.CancellationToken);

        Assert.Equal(
            $$$"""{"type":"dns-01","url":"{{{challenge.Url}}}","status":"invalid","token":"{{{challenge.Token}}}","error":{"type":"urn:ietf:params:acme:error:unauthorized","detail":"The TXT records at _acme-challenge.www.example.test on name server 192.0.2.53 for example.test do not include the one expected for this Account and Challenge. Check that the record was published by the client holding this Account's key."}}""",
            failed.Body);
        Assert.StartsWith("""{"identifier":{"type":"dns","value":"www.example.test"},"status":"invalid",""", authorization.Body);
    }
}
