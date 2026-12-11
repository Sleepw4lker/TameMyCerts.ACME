using System.Net;
using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Validation;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// A deployment names the challenge types it offers in <c>Acme:Validation:OfferedChallengeTypes</c>
/// (ADR 0053). Nothing configured is every type the build implements; a value is the whole offer,
/// for every Certificate Template alike, and takes effect for the next Order placed.
/// </summary>
public sealed class ChallengeOfferTests
{
    private const string Name = """{"identifiers":[{"type":"dns","value":"www.example.test"}]}""";
    private const string Other = """{"identifiers":[{"type":"dns","value":"other.example.test"}]}""";
    private const string Wildcard = """{"identifiers":[{"type":"dns","value":"*.example.test"}]}""";

    private static AcmeServerHarness Harness(string? offered = null)
    {
        AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

        return offered is null ? harness : harness.WithList("Acme:Validation:OfferedChallengeTypes", offered.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
    }

    private static async Task<IReadOnlyList<string>> OfferFor(AcmeTestClient client, string order)
    {
        AcmeResponse placed = await client.NewOrderAsync(order, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Created, placed.StatusCode);
        AcmeResponse authorization = await client.PostAsync(
            RawJson.Strings(placed.Body, "authorizations").Single(),
            "",
            TestContext.Current.CancellationToken);

        return AcmeTestClient.ChallengeTypesOf(authorization.Body);
    }

    [Fact]
    public void Every_validator_in_the_build_is_recorded_as_an_implemented_type_under_its_own_name()
    {
        // The type's name is given beside the validator at registration, because the validators
        // are scoped and need their ports; this is what keeps the two from drifting apart.
        using AcmeServerHarness harness = Harness();
        using IServiceScope scope = harness.Services.CreateScope();

        string[] validators =
        [
            .. scope.ServiceProvider.GetRequiredService<IEnumerable<IChallengeValidator>>()
                .Select(validator => validator.Type)
                .Order(StringComparer.Ordinal),
        ];
        string[] implemented =
        [
            .. harness.Services.GetRequiredService<IEnumerable<ImplementedChallengeType>>()
                .Select(type => type.Name)
                .Order(StringComparer.Ordinal),
        ];

        Assert.Equal(["dns-01", "dns-persist-01", "http-01", "tls-alpn-01"], validators);
        Assert.Equal(validators, implemented);
    }

    [Fact]
    public async Task Offers_only_the_configured_challenge_types()
    {
        using AcmeServerHarness harness = Harness("dns-01");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        Assert.Equal(["dns-01"], await OfferFor(client, Name));
    }

    [Fact]
    public async Task Reads_the_configured_types_without_regard_to_case_or_repetition()
    {
        using AcmeServerHarness harness = Harness(" HTTP-01, http-01 ,Tls-Alpn-01 ");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        Assert.Equal(["http-01", "tls-alpn-01"], await OfferFor(client, Name));
    }

    [Fact]
    public async Task Refuses_an_Identifier_none_of_the_offered_types_can_prove()
    {
        // A wildcard can only be proved in DNS. A deployment that withholds dns-01 cannot issue
        // for one, and says so when the Order is placed rather than accepting it into an
        // Authorization nothing can complete.
        using AcmeServerHarness harness = Harness("http-01,tls-alpn-01");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse response = await client.NewOrderAsync(Wildcard, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:rejectedIdentifier","detail":"No challenge type this ACME Server offers can prove control of '*.example.test'.","status":400}""",
            response.Body);
    }

    [Fact]
    public async Task A_changed_setting_governs_the_next_Order_without_a_restart()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        Assert.Equal(["dns-01", "http-01", "tls-alpn-01"], await OfferFor(client, Name));

        harness.ReloadList("Acme:Validation:OfferedChallengeTypes", "tls-alpn-01");

        // Another name: the same request again would be answered with the Order placed before the
        // change (ADR 0077).
        Assert.Equal(["tls-alpn-01"], await OfferFor(client, Other));
    }
}
