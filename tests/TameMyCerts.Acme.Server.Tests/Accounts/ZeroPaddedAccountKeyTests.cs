using System.Buffers.Text;
using System.Net;
using System.Text.Json.Nodes;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Accounts;

/// <summary>
/// A JWK whose coordinate carries leading zero octets past the curve's length is the same key as
/// the canonical one, with the same RFC 7638 thumbprint (#1192). So it finds the Account that key
/// has rather than making a second one, and a rollover to it is to the key another Account already
/// has: one key has one identity wherever a JWK names it.
/// </summary>
public sealed class ZeroPaddedAccountKeyTests
{
    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    /// <summary>The key's JWK with zero octets prepended to the decoded value of one coordinate.</summary>
    private static string Padded(AcmeSigningKey key, string coordinate, int zeros = 1)
    {
        JsonObject jwk = JsonNode.Parse(key.Jwk)!.AsObject();
        jwk[coordinate] = Base64Url.EncodeToString([.. new byte[zeros], .. Base64Url.DecodeFromChars(jwk[coordinate]!.GetValue<string>())]);

        return jwk.ToJsonString();
    }

    private static async Task<string[]> AccountRowsAsync(AcmeServerHarness harness) =>
        [.. (await DatabaseState.OfAsync(harness, TestContext.Current.CancellationToken))
            .Split('\n')
            .Where(line => line.StartsWith("account ", StringComparison.Ordinal))];

    [Theory]
    [InlineData("""{"onlyReturnExisting":true}""", "x")]
    [InlineData("""{"onlyReturnExisting":true}""", "y")]
    [InlineData("""{"termsOfServiceAgreed":true}""", "x")]
    public async Task A_newAccount_with_a_zero_padded_coordinate_finds_the_existing_Account_and_creates_no_second_one(string payload, string coordinate)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        AcmeResponse registered = await client.RegisterAsync(TestContext.Current.CancellationToken);
        string[] before = await AccountRowsAsync(harness);
        client.AccountUrl = null;

        AcmeResponse found = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            payload,
            TestContext.Current.CancellationToken,
            jws => jws.JwkJson = Padded(client.Key, coordinate));

        Assert.Equal(HttpStatusCode.OK, found.StatusCode);
        Assert.Equal(registered.Location, found.Location);
        Assert.Single(before);
        Assert.Equal(before, await AccountRowsAsync(harness));
    }

    [Theory]
    [InlineData("x", 1)]
    [InlineData("y", 1)]
    [InlineData("x", 5)]
    public async Task A_rollover_to_another_Accounts_key_in_zero_padded_form_is_refused_with_409(string coordinate, int zeros)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient alice = new(harness);
        using AcmeTestClient bob = new(harness);
        await alice.RegisterAsync(TestContext.Current.CancellationToken);
        await bob.RegisterAsync(TestContext.Current.CancellationToken);
        string before = await DatabaseState.OfAsync(harness, TestContext.Current.CancellationToken);

        AcmeResponse refused = await alice.RollKeyAsync(
            bob.Key,
            TestContext.Current.CancellationToken,
            configureInner: jws => jws.JwkJson = Padded(bob.Key, coordinate, zeros));

        Assert.Equal(HttpStatusCode.Conflict, refused.StatusCode);
        Assert.Equal(bob.AccountUrl, refused.Location);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:malformed","detail":"The new key is already the key of another Account, named in the Location header.","status":409}""",
            refused.Body);
        Assert.Equal(before, await DatabaseState.OfAsync(harness, TestContext.Current.CancellationToken));
    }
}
