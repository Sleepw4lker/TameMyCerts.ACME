using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Validation;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// Placing an Order (RFC 8555 §7.4), asserted on the raw response: the Location a client polls,
/// and the order object it walks into Authorizations.
/// </summary>
public sealed partial class NewOrderTests
{
    private const string CertificationAuthority = "CONTOSO-ISSUING-CA";
    private const string CertificateTemplate = "AcmeWebServer";

    [GeneratedRegex("^https://acme[.]example[.]test/acme/order/[0-9a-f]{32}$")]
    private static partial Regex OrderUrl();

    [GeneratedRegex("^https://acme[.]example[.]test/acme/authz/[0-9a-f]{32}$")]
    private static partial Regex AuthorizationUrl();

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            CertificationAuthority,
            new CertificateTemplateSpec(CertificateTemplate));

    [Fact]
    public async Task Places_an_Order_with_201_a_Location_and_the_order_object()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse response = await client.NewOrderAsync(
            """{"identifiers":[{"type":"dns","value":"www.example.test"}]}""",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.Equal("application/json", response.ContentType);
        Assert.Matches(OrderUrl(), response.Location!);
        string authorization = Assert.Single(RawJson.Strings(response.Body, "authorizations"));
        Assert.Matches(AuthorizationUrl(), authorization);
        Assert.Equal(
            $$"""{"status":"pending","expires":"2026-03-01T14:00:00Z","identifiers":[{"type":"dns","value":"www.example.test"}],"authorizations":["{{authorization}}"],"finalize":"{{response.Location}}/finalize"}""",
            response.Body);
    }

    [Fact]
    public async Task Every_authorization_entry_is_a_non_empty_absolute_URL_because_at_least_one_client_does_no_defensive_filtering()
    {
        // acme.sh takes the authorizations array as-is and fetches every entry; an empty or
        // relative entry is a hard failure for it, not something it skips.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse response = await client.NewOrderAsync(
            """{"identifiers":[{"type":"dns","value":"www.example.test"},{"type":"dns","value":"api.example.test"},{"type":"ip","value":"192.0.2.10"}]}""",
            TestContext.Current.CancellationToken);

        IReadOnlyList<string> authorizations = RawJson.Strings(response.Body, "authorizations");
        Assert.Equal(3, authorizations.Count);
        Assert.All(authorizations, url =>
        {
            Assert.Matches(AuthorizationUrl(), url);
            Assert.True(Uri.IsWellFormedUriString(url, UriKind.Absolute));
        });
        Assert.Equal(authorizations.Count, authorizations.Distinct().Count());
    }

    [Fact]
    public async Task Reports_identifiers_canonical_deduplicated_and_in_a_stable_order()
    {
        // The compact substring and the authorizations pattern also pin the single-line form:
        // acme.sh extracts the authorizations array with a line-oriented regular expression.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse response = await client.NewOrderAsync(
            """{"identifiers":[{"type":"ip","value":"2001:DB8:0::1"},{"type":"dns","value":"WWW.Example.TEST"},{"type":"dns","value":"api.example.test"},{"type":"dns","value":"www.example.test"}]}""",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.Contains(
            """
            "identifiers":[{"type":"dns","value":"api.example.test"},{"type":"dns","value":"www.example.test"},{"type":"ip","value":"2001:db8::1"}],"authorizations":["https://acme.example.test/acme/authz/
            """,
            response.Body);
        Assert.Matches("\"authorizations\":\\[(\"https://acme[.]example[.]test/acme/authz/[0-9a-f]{32}\",?){3}\\]", response.Body);
    }

    [Fact]
    public async Task An_Order_naming_no_profile_reports_none_until_a_Certificate_Template_is_chosen_for_it()
    {
        // draft-ietf-acme-profiles would rather the server picked one here; the key that decides
        // arrives with the CSR, so the member appears at finalization (ADR 0050).
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse response = await client.NewOrderAsync(
            """{"identifiers":[{"type":"dns","value":"www.example.test"}]}""",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.DoesNotContain("profile", response.Body);
    }

    [Fact]
    public async Task Refuses_an_Order_that_is_not_signed_by_a_registered_Account()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.NewOrderAsync(
            """{"identifiers":[{"type":"dns","value":"www.example.test"}]}""",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("takes the Account's URL in 'kid'", response.Body);
    }

    [Theory]
    [InlineData("not json", "The request payload is not the JSON object this resource takes.")]
    [InlineData("{}", "The order must name at least one identifier.")]
    [InlineData("""{"identifiers":[]}""", "The order must name at least one identifier.")]
    [InlineData("""{"identifiers":[{"type":"dns"}]}""", "An identifier needs a non-empty value.")]
    [InlineData("""{"identifiers":[{"type":"dns","value":""}]}""", "An identifier needs a non-empty value.")]
    [InlineData("""{"identifiers":[{"type":"dns","value":"www.example.test"},{"type":"ip","value":""}]}""", "An identifier needs a non-empty value.")]
    [InlineData(
        """{"identifiers":[{"type":"dns","value":"www.example.test"}],"notBefore":"2026-03-01T00:00:00Z"}""",
        "notBefore and notAfter are not supported; the certificate's validity is set by the profile.")]
    [InlineData(
        """{"identifiers":[{"type":"dns","value":"www.example.test"}],"notAfter":"2026-06-01T00:00:00Z"}""",
        "notBefore and notAfter are not supported; the certificate's validity is set by the profile.")]
    public async Task Refuses_a_payload_that_is_not_an_order_it_can_place_as_malformed(string payload, string detail)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse response = await client.NewOrderAsync(payload, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            $$"""{"type":"urn:ietf:params:acme:error:malformed","detail":"{{detail}}","status":400}""",
            response.Body);
    }

    [Theory]
    [InlineData("""{"identifiers":[null]}""")]
    [InlineData("""{"identifiers":[{"type":"dns","value":"www.example.test"},null]}""")]
    [InlineData("""{"identifiers":[null,{"type":"dns","value":"www.example.test"}]}""")]
    public async Task Refuses_an_identifiers_array_holding_null_instead_of_an_identifier_object_as_malformed(string payload)
    {
        // RFC 8555 §7.1.3: every entry of 'identifiers' is an identifier object. A null entry is
        // none, and the Identifier beside it is not ordered on its own.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse response = await client.NewOrderAsync(payload, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("\"type\":\"urn:ietf:params:acme:error:malformed\"", response.Body);
        Assert.Null(response.Location);
    }

    [Fact]
    public async Task Refuses_more_than_a_hundred_identifiers()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        string identifiers = string.Join(
            ",",
            Enumerable.Range(1, 101).Select(index => $$"""{"type":"dns","value":"host{{index}}.example.test"}"""));

        AcmeResponse response = await client.NewOrderAsync(
            $$"""{"identifiers":[{{identifiers}}]}""",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("\"detail\":\"An order may name at most 100 identifiers.\"", response.Body);
    }

    [Fact]
    public async Task Counts_the_hundred_identifier_maximum_after_duplicates_are_removed()
    {
        // As Boulder does: 101 entries naming 100 Identifiers, one of them twice in another
        // spelling, make a valid Order of 100.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        string identifiers = string.Join(
            ",",
            Enumerable.Range(1, 100)
                .Select(index => $$"""{"type":"dns","value":"host{{index}}.example.test"}""")
                .Append("""{"type":"dns","value":"HOST1.Example.Test"}"""));

        AcmeResponse response = await client.NewOrderAsync(
            $$"""{"identifiers":[{{identifiers}}]}""",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.Equal(100, RawJson.Strings(response.Body, "authorizations").Count);
    }

    [Theory]
    [InlineData("""{"type":"email","value":"admin@example.test"}""", "unsupportedIdentifier", "Identifier type 'email' is not supported; use 'dns' or 'ip'.")]
    [InlineData("""{"value":"www.example.test"}""", "unsupportedIdentifier", "Identifier type '' is not supported; use 'dns' or 'ip'.")]
    [InlineData("""{"type":"dns","value":"www.exa mple.test"}""", "rejectedIdentifier", "DNS name 'www.exa mple.test' contains a character other than letters, digits, hyphens and dots.")]
    [InlineData("""{"type":"dns","value":"xn--a.example.test"}""", "rejectedIdentifier", "DNS name 'xn--a.example.test' has a label that begins with 'xn--' but is not valid Punycode (RFC 3492); send the A-label your IDN conversion produces.")]
    [InlineData("""{"type":"dns","value":"192.0.2.10"}""", "rejectedIdentifier", "'192.0.2.10' is an IP address; send it with type 'ip'.")]
    [InlineData("""{"type":"dns","value":"167837953"}""", "rejectedIdentifier", "'167837953' reads as the IPv4 address 10.1.1.1 everywhere it is looked up, so it cannot be validated as a DNS name; to order an address, send it with type 'ip' in dotted-decimal form.")]
    [InlineData("""{"type":"ip","value":"192.0.2"}""", "rejectedIdentifier", "'192.0.2' is not an IPv4 address in dotted-decimal form.")]
    [InlineData("""{"type":"ip","value":"www.example.test"}""", "rejectedIdentifier", "'www.example.test' is not an IP address.")]
    [InlineData("""{"type":"ip","value":"127.0.0.1"}""", "rejectedIdentifier", "'127.0.0.1' is a loopback address, which this ACME Server does not validate against.")]
    [InlineData("""{"type":"ip","value":"169.254.1.1"}""", "rejectedIdentifier", "'169.254.1.1' is a link-local address, which this ACME Server does not validate against.")]
    [InlineData("""{"type":"ip","value":"::1"}""", "rejectedIdentifier", "'::1' is a loopback address, which this ACME Server does not validate against.")]
    [InlineData("""{"type":"ip","value":"::ffff:10.0.0.1"}""", "rejectedIdentifier", "'::ffff:10.0.0.1' is an IPv4 address written as an IPv4-mapped IPv6 address; order it as '10.0.0.1'.")]
    [InlineData("""{"type":"ip","value":"::ffff:127.0.0.1"}""", "rejectedIdentifier", "'::ffff:127.0.0.1' is an IPv4 address written as an IPv4-mapped IPv6 address; order it as '127.0.0.1'.")]
    public async Task Refuses_an_identifier_it_cannot_certify_naming_what_is_wrong_with_it(
        string identifier,
        string problemType,
        string detail)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse response = await client.NewOrderAsync(
            $$"""{"identifiers":[{{identifier}}]}""",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            $$"""{"type":"urn:ietf:params:acme:error:{{problemType}}","detail":"{{detail}}","status":400}""",
            response.Body);
    }

    [Fact]
    public async Task Refuses_the_whole_Order_when_one_Identifier_is_an_IPv4_mapped_address()
    {
        // As for any rejected Identifier: the valid ones beside it are not ordered on their own.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse response = await client.NewOrderAsync(
            """{"identifiers":[{"type":"dns","value":"www.example.test"},{"type":"ip","value":"192.0.2.10"},{"type":"ip","value":"::ffff:192.0.2.11"}]}""",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:rejectedIdentifier","detail":"'::ffff:192.0.2.11' is an IPv4 address written as an IPv4-mapped IPv6 address; order it as '192.0.2.11'.","status":400}""",
            response.Body);
        Assert.Null(response.Location);
    }

    [Theory]
    [InlineData("*.10.0.0.1", "'*.10.0.0.1' is a wildcard over the IP address 10.0.0.1; a wildcard needs a DNS name.")]
    [InlineData("*.10.1", "'*.10.1' is a wildcard over a name that reads as the IPv4 address 10.0.0.1 everywhere it is looked up; a wildcard needs a DNS name.")]
    public async Task Refuses_a_wildcard_over_an_IP_address_and_creates_no_Authorization(string wildcard, string detail)
    {
        // The wildcard's Authorization would name the address as a dns Identifier, which is
        // refused everywhere else; the Order is refused before anything is written.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse response = await client.NewOrderAsync(
            $$"""{"identifiers":[{"type":"dns","value":"www.example.test"},{"type":"dns","value":"{{wildcard}}"}]}""",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            $$"""{"type":"urn:ietf:params:acme:error:rejectedIdentifier","detail":"{{detail}}","status":400}""",
            response.Body);
        Assert.Null(response.Location);
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();
        AcmeDbContext database = scope.ServiceProvider.GetRequiredService<AcmeDbContext>();
        Assert.Equal(0, await database.Orders.CountAsync(TestContext.Current.CancellationToken));
        Assert.Equal(0, await database.Authorizations.CountAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Refuses_an_Identifier_no_registered_validator_can_prove_control_of()
    {
        // ADR 0008: an Authorization offers the intersection of the registered validators and
        // what the Identifier permits. A wildcard permits only DNS validation; in a build without
        // it the Order is refused rather than accepted into an Authorization nothing can
        // complete, and nothing is written.
        using AcmeServerHarness harness = Harness().WithoutChallengeValidator<Dns01ChallengeValidator>();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse response = await client.NewOrderAsync(
            """{"identifiers":[{"type":"dns","value":"www.example.test"},{"type":"dns","value":"*.example.test"}]}""",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:rejectedIdentifier","detail":"No challenge type this ACME Server offers can prove control of '*.example.test'.","status":400}""",
            response.Body);
    }

    [Theory]
    [InlineData("""{"identifiers":[{"type":"dns","value":"www\uD800.example.test"}]}""")]
    [InlineData("""{"identifiers":[{"type":"dns\uDC00","value":"www.example.test"}]}""")]
    [InlineData("""{"identifiers":[{"type":"dns","value":"www.example.test"}],"profile":"AcmeWebServer\uD800"}""")]
    [InlineData("""{"identifiers":[{"type":"dns","value":"www.example.test"}],"replaces":"aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE\uD800"}""")]
    public async Task Refuses_a_member_holding_an_unpaired_surrogate_escape_as_malformed_not_a_server_error(string payload)
    {
        // The escapes reach the server as written (the raw string keeps the backslash), so the
        // parser, not the test's own encoder, is the one that meets the unpaired surrogate.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse response = await client.NewOrderAsync(payload, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:malformed","detail":"The request payload is not the JSON object this resource takes.","status":400}""",
            response.Body);
    }
}

/// <summary>
/// Pulls one member out of a raw response body so that a test can follow a URL. Navigation only:
/// assertions are made on the raw body, never on what this returns.
/// </summary>
public static class RawJson
{
    public static IReadOnlyList<string> Strings(string body, string member)
    {
        using var document = JsonDocument.Parse(body);

        return [.. document.RootElement.GetProperty(member).EnumerateArray().Select(element => element.GetString()!)];
    }

    /// <summary>One member of a body as the raw JSON it was sent as, so a nested object is asserted whole.</summary>
    public static string Raw(string body, string member)
    {
        using var document = JsonDocument.Parse(body);

        return document.RootElement.GetProperty(member).GetRawText();
    }

    public static string Text(string body, string member)
    {
        using var document = JsonDocument.Parse(body);

        return document.RootElement.GetProperty(member).GetString()!;
    }

    /// <summary>The identifier objects of an order body, as type and value pairs, in the order listed.</summary>
    public static IReadOnlyList<(string Type, string Value)> Identifiers(string body)
    {
        using var document = JsonDocument.Parse(body);

        return
        [
            .. document.RootElement
                .GetProperty("identifiers")
                .EnumerateArray()
                .Select(element => (element.GetProperty("type").GetString()!, element.GetProperty("value").GetString()!)),
        ];
    }
}
