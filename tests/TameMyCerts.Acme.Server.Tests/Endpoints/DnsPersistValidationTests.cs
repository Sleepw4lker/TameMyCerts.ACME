using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// <c>dns-persist-01</c> (draft-ietf-acme-dns-persist-03) through the HTTP seam: opt-in, what the
/// directory and the challenge object say, and a client that proves control with a record
/// published once.
/// </summary>
public sealed class DnsPersistValidationTests
{
    private const string Persist = "dns-persist-01";
    private const string Prefix = "https://acme.example.test/acme/account-hash/";

    private static readonly IPAddress s_nameServer = IPAddress.Parse("192.0.2.53");

    private static AcmeServerHarness Harness(string? offered = "dns-01,dns-persist-01")
    {
        AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));
        harness.DnsResolver.WithZone("example.test", "ns1.example.test", s_nameServer);

        return offered is null ? harness : harness.WithList("Acme:Validation:OfferedChallengeTypes", offered.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
    }

    /// <summary>The value a DNS administrator publishes as <c>accounturi</c>, built from the draft's description.</summary>
    private static string AccountUri(string name, string thumbprint, string accountUrl)
    {
        byte[] data = [(byte)name.Length, .. Encoding.ASCII.GetBytes(name), .. Encoding.ASCII.GetBytes(thumbprint), .. Encoding.ASCII.GetBytes(accountUrl)];

        return Prefix + "sha-256/" + Convert.ToBase64String(SHA256.HashData(data)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    private static async Task<string> DirectoryAsync(AcmeServerHarness harness)
    {
        using HttpClient client = harness.CreateClient();

        return await client.GetStringAsync("/acme/directory", TestContext.Current.CancellationToken);
    }

    private static async Task<(string OrderUrl, string AuthorizationUrl, string AuthorizationBody)> PlaceOrderAsync(AcmeTestClient client, string name)
    {
        AcmeResponse order = await client.NewOrderAsync(
            $$"""{"identifiers":[{"type":"dns","value":"{{name}}"}]}""",
            TestContext.Current.CancellationToken);
        string authorizationUrl = RawJson.Strings(order.Body, "authorizations").Single();
        AcmeResponse authorization = await client.PostAsync(authorizationUrl, "", TestContext.Current.CancellationToken);

        return (order.Location!, authorizationUrl, authorization.Body);
    }

    private static string ChallengeUrl(string authorizationBody)
    {
        using var document = JsonDocument.Parse(authorizationBody);

        return document.RootElement.GetProperty("challenges").EnumerateArray()
            .Single(element => element.GetProperty("type").GetString() == Persist)
            .GetProperty("url").GetString()!;
    }

    [Fact]
    public async Task Is_not_offered_and_not_in_the_directory_until_the_deployment_lists_it()
    {
        using AcmeServerHarness harness = Harness(offered: null);
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        (_, _, string authorization) = await PlaceOrderAsync(client, "www.example.test");
        string directory = await DirectoryAsync(harness);

        Assert.Equal(["dns-01", "http-01", "tls-alpn-01"], AcmeTestClient.ChallengeTypesOf(authorization));
        Assert.DoesNotContain("issuerDomainNames", directory);
        Assert.DoesNotContain("accountHashPrefix", directory);
    }

    [Fact]
    public async Task Names_the_issuer_and_the_hash_prefix_in_the_directory_once_listed()
    {
        using AcmeServerHarness harness = Harness();

        string directory = await DirectoryAsync(harness);

        Assert.EndsWith(
            """"meta":{"profiles":{"AcmeWebServer":"https://acme.example.test/profiles/AcmeWebServer"},"issuerDomainNames":["acme.example.test"],"accountHashPrefix":"https://acme.example.test/acme/account-hash/"}}"""",
            directory);
    }

    [Fact]
    public async Task Advertises_the_configured_issuer_domain_names_instead_of_the_host()
    {
        using AcmeServerHarness harness = Harness().WithList("Acme:Validation:DnsPersistIssuerDomainNames", "contoso.test", "pki.contoso.test");

        string directory = await DirectoryAsync(harness);

        Assert.Contains(""""issuerDomainNames":["contoso.test","pki.contoso.test"]"""", directory);
    }

    [Fact]
    public async Task Offers_a_wildcard_both_DNS_types_and_a_name_the_others_beside_them()
    {
        using AcmeServerHarness harness = Harness("dns-01,dns-persist-01,http-01");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        (_, _, string wildcard) = await PlaceOrderAsync(client, "*.example.test");
        (_, _, string name) = await PlaceOrderAsync(client, "www.example.test");

        Assert.Equal(["dns-01", "dns-persist-01"], AcmeTestClient.ChallengeTypesOf(wildcard));
        Assert.Equal(["dns-01", "dns-persist-01", "http-01"], AcmeTestClient.ChallengeTypesOf(name));
    }

    [Fact]
    public async Task The_challenge_object_carries_the_issuer_domain_names_and_no_token()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        (_, _, string authorization) = await PlaceOrderAsync(client, "www.example.test");
        string url = ChallengeUrl(authorization);
        AcmeResponse challenge = await client.PostAsync(url, "", TestContext.Current.CancellationToken);

        Assert.Equal(
            $$"""{"type":"dns-persist-01","url":"{{url}}","status":"pending","issuerDomainNames":["acme.example.test"]}""",
            challenge.Body);
    }

    [Fact]
    public async Task A_record_published_once_proves_control_and_the_Order_reaches_ready()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        harness.DnsResolver.Publish(
            s_nameServer,
            new DnsRecord(
                "_validation-persist.www.example.test",
                DnsRecordType.Txt,
                $"acme.example.test; accounturi={AccountUri("www.example.test", client.Key.Thumbprint, client.AccountUrl!)}"));
        (string orderUrl, _, string authorization) = await PlaceOrderAsync(client, "www.example.test");

        await client.PostAsync(ChallengeUrl(authorization), "{}", TestContext.Current.CancellationToken);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse ready = await client.PostAsync(orderUrl, "", TestContext.Current.CancellationToken);

        Assert.StartsWith("""{"status":"ready",""", ready.Body);
    }

    [Fact]
    public async Task A_record_published_before_a_key_rollover_still_proves_control_afterwards()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient oldClient = new(harness);
        using var newKey = AcmeSigningKey.Es256();
        await oldClient.RegisterAsync(TestContext.Current.CancellationToken);
        harness.DnsResolver.Publish(
            s_nameServer,
            new DnsRecord(
                "_validation-persist.www.example.test",
                DnsRecordType.Txt,
                $"acme.example.test; accounturi={AccountUri("*", oldClient.Key.Thumbprint, oldClient.AccountUrl!)}"));
        await oldClient.RollKeyAsync(newKey, TestContext.Current.CancellationToken);
        using AcmeTestClient newClient = oldClient.WithKey(harness, newKey);
        (string orderUrl, _, string authorization) = await PlaceOrderAsync(newClient, "www.example.test");

        await newClient.PostAsync(ChallengeUrl(authorization), "{}", TestContext.Current.CancellationToken);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse ready = await newClient.PostAsync(orderUrl, "", TestContext.Current.CancellationToken);

        Assert.StartsWith("""{"status":"ready",""", ready.Body);
    }

    [Fact]
    public async Task The_Authorization_ends_at_the_persistUntil_of_the_record_when_that_is_sooner_than_a_week()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        long until = new DateTimeOffset(2026, 3, 3, 12, 0, 0, TimeSpan.Zero).ToUnixTimeSeconds();
        harness.DnsResolver.Publish(
            s_nameServer,
            new DnsRecord(
                "_validation-persist.www.example.test",
                DnsRecordType.Txt,
                $"acme.example.test; accounturi={AccountUri("www.example.test", client.Key.Thumbprint, client.AccountUrl!)}; persistUntil={until}"));
        (_, string authorizationUrl, string authorization) = await PlaceOrderAsync(client, "www.example.test");

        await client.PostAsync(ChallengeUrl(authorization), "{}", TestContext.Current.CancellationToken);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse valid = await client.PostAsync(authorizationUrl, "", TestContext.Current.CancellationToken);

        Assert.StartsWith("""{"identifier":{"type":"dns","value":"www.example.test"},"status":"valid","expires":"2026-03-03T12:00:00Z",""", valid.Body);
    }

    [Fact]
    public async Task A_record_that_binds_another_Account_fails_the_Challenge()
    {
        using AcmeServerHarness harness = Harness().WithList("Acme:Validation:RetryDelays");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        harness.DnsResolver.Publish(
            s_nameServer,
            new DnsRecord(
                "_validation-persist.www.example.test",
                DnsRecordType.Txt,
                $"acme.example.test; accounturi={AccountUri("www.example.test", client.Key.Thumbprint, client.AccountUrl! + "x")}"));
        (_, _, string authorization) = await PlaceOrderAsync(client, "www.example.test");
        string url = ChallengeUrl(authorization);

        await client.PostAsync(url, "{}", TestContext.Current.CancellationToken);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse failed = await client.PostAsync(url, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, failed.StatusCode);
        Assert.Contains(""""status":"invalid"""", failed.Body);
        Assert.Contains("urn:ietf:params:acme:error:unauthorized", failed.Body);
        Assert.DoesNotContain("token", failed.Body);
    }

    [Fact]
    public async Task Declines_a_well_formed_ancestorDomain_as_unauthorized_and_leaves_the_Challenge_pending()
    {
        // Draft -03 section 6.2 item 1: a CA "MUST recognize the ancestorDomain field ... and MUST
        // NOT silently ignore it"; item 4: if "its policy does not permit subdomain validation at
        // the requested ancestorDomain, the CA MUST reject the challenge with an unauthorized error".
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        (_, _, string authorization) = await PlaceOrderAsync(client, "www.example.test");
        string url = ChallengeUrl(authorization);

        AcmeResponse declined = await client.PostAsync(url, """{"ancestorDomain":"example.test"}""", TestContext.Current.CancellationToken);
        AcmeResponse challenge = await client.PostAsync(url, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, declined.StatusCode);
        Assert.Equal("urn:ietf:params:acme:error:unauthorized", RawJson.Text(declined.Body, "type"));
        Assert.Equal(
            "This ACME Server does not validate dns-persist-01 at an ancestor domain. Publish the record at " +
            "_validation-persist.www.example.test and answer the Challenge with {}.",
            RawJson.Text(declined.Body, "detail"));
        Assert.Contains(""""status":"pending"""", challenge.Body);
    }

    [Fact]
    public async Task Declines_an_ancestorDomain_of_a_wildcard_s_base_name()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        (_, _, string authorization) = await PlaceOrderAsync(client, "*.www.example.test");
        string url = ChallengeUrl(authorization);

        AcmeResponse declined = await client.PostAsync(url, """{"ancestorDomain":"example.test"}""", TestContext.Current.CancellationToken);
        AcmeResponse itself = await client.PostAsync(url, """{"ancestorDomain":"www.example.test"}""", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, declined.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, itself.StatusCode);
    }

    [Theory]
    [InlineData("1", "The ancestorDomain member must be a JSON string.")]
    [InlineData("null", "The ancestorDomain member must be a JSON string.")]
    [InlineData("\"\\uD800\"", "The ancestorDomain member must be a JSON string.")]
    [InlineData("\"\"", "The ancestorDomain '' is not a lowercase A-label domain name without a trailing dot or a wildcard prefix.")]
    [InlineData("\"Example.test\"", "The ancestorDomain 'Example.test' is not a lowercase A-label domain name without a trailing dot or a wildcard prefix.")]
    [InlineData("\"example.test.\"", "The ancestorDomain 'example.test.' is not a lowercase A-label domain name without a trailing dot or a wildcard prefix.")]
    [InlineData("\"*.example.test\"", "The ancestorDomain '*.example.test' is not a lowercase A-label domain name without a trailing dot or a wildcard prefix.")]
    [InlineData("\"xn--a.example.test\"", "The ancestorDomain 'xn--a.example.test' is not a lowercase A-label domain name without a trailing dot or a wildcard prefix.")]
    [InlineData("\"www.example.test\"", "The ancestorDomain 'www.example.test' is not a proper ancestor of www.example.test: it must be that name with one or more of its leading labels removed.")]
    [InlineData("\"ample.test\"", "The ancestorDomain 'ample.test' is not a proper ancestor of www.example.test: it must be that name with one or more of its leading labels removed.")]
    [InlineData("\"other.test\"", "The ancestorDomain 'other.test' is not a proper ancestor of www.example.test: it must be that name with one or more of its leading labels removed.")]
    public async Task Refuses_an_ancestorDomain_that_is_not_a_proper_ancestor_in_canonical_form_as_malformed(string value, string detail)
    {
        // Draft -03 section 6.2 items 2 and 3: a value that "is not a JSON string or violates these
        // syntax or length rules", or that is not "a whole-label proper suffix of A", is rejected
        // "with a malformed error", and the challenge stays as it was.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        (_, _, string authorization) = await PlaceOrderAsync(client, "www.example.test");
        string url = ChallengeUrl(authorization);

        AcmeResponse refused = await client.PostAsync(url, $$"""{"ancestorDomain":{{value}}}""", TestContext.Current.CancellationToken);
        AcmeResponse challenge = await client.PostAsync(url, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal("urn:ietf:params:acme:error:malformed", RawJson.Text(refused.Body, "type"));
        Assert.Equal(detail, RawJson.Text(refused.Body, "detail"));
        Assert.Contains(""""status":"pending"""", challenge.Body);
    }

    [Fact]
    public async Task Refuses_an_ancestorDomain_added_after_the_Challenge_accepted_a_response_as_malformed()
    {
        // Draft -03 section 4: "A CA MUST reject with an HTTP malformed error ... any POST to an
        // accepted pending, processing, or already-finalized challenge that attempts to change,
        // add, or remove ancestorDomain."
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        (_, _, string authorization) = await PlaceOrderAsync(client, "www.example.test");
        string url = ChallengeUrl(authorization);
        await client.PostAsync(url, "{}", TestContext.Current.CancellationToken);

        AcmeResponse refused = await client.PostAsync(url, """{"ancestorDomain":"example.test"}""", TestContext.Current.CancellationToken);
        AcmeResponse again = await client.PostAsync(url, "{}", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal("urn:ietf:params:acme:error:malformed", RawJson.Text(refused.Body, "type"));
        Assert.Equal(
            "This Challenge has already accepted a response without ancestorDomain, and a later response may not add one.",
            RawJson.Text(refused.Body, "detail"));
        Assert.Equal(HttpStatusCode.OK, again.StatusCode);
        Assert.Contains(""""status":"processing"""", again.Body);
    }

    [Fact]
    public async Task Ignores_an_ancestorDomain_sent_to_a_Challenge_of_another_type()
    {
        // RFC 8555 section 7.5.1 leaves a member a challenge type does not define to be ignored;
        // ancestorDomain is defined for dns-persist-01 alone.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        (_, _, string authorization) = await PlaceOrderAsync(client, "www.example.test");
        string url = AcmeTestClient.ChallengeOf(authorization, "dns-01").Url;

        AcmeResponse attempted = await client.PostAsync(url, """{"ancestorDomain":"example.test"}""", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, attempted.StatusCode);
        Assert.Contains(""""status":"processing"""", attempted.Body);
    }
}
