using System.Net;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// A refused key rollover (RFC 8555 §7.3.5) changes nothing: the old key still signs for the
/// Account, the new key is bound to no Account, no Account Key History row and no
/// AccountKeyRolledOver Audit Event is written, and another Account, named or not, is untouched.
/// One fixture asserts all of that for every way the inner JWS or its keyChange object can be
/// wrong. An inner JWS carrying both <c>jwk</c> and <c>kid</c>, and one whose <c>alg</c> is not
/// supported, are <see cref="Protocol.KidPathRefusalTests"/>'s cases and not repeated here.
/// </summary>
public sealed class KeyRolloverRefusalTests
{
    /// <summary>Deeper than the 64 levels the JWS parser reads.</summary>
    private const int TooDeep = 65;

    public enum Refusal
    {
        /// <summary>The inner <c>url</c> is newAccount's, not the outer one.</summary>
        InnerUrlIsAnother,

        /// <summary>The keyChange object's <c>account</c> is the other Account.</summary>
        AccountNamesTheOtherAccount,

        /// <summary>The keyChange object has no <c>account</c>.</summary>
        AccountNamesNone,

        /// <summary>The keyChange object has no <c>oldKey</c>.</summary>
        OldKeyMissing,

        /// <summary>The keyChange object's <c>oldKey</c> is the other Account's key.</summary>
        OldKeyIsTheOtherAccountsKey,

        /// <summary>The keyChange object's <c>oldKey</c> is a string, not a JWK.</summary>
        OldKeyNotAJwk,

        /// <summary>The inner JWS embeds the new key but is signed by the other Account's key.</summary>
        InnerSignedByAnotherKey,

        /// <summary>The inner JWS names the Account in <c>kid</c> and carries no <c>jwk</c>.</summary>
        InnerKidInsteadOfJwk,

        /// <summary>The inner JWS of an ES256 key claims ES384.</summary>
        InnerAlgDoesNotFitTheNewKey,

        /// <summary>The inner JWS of an ES256 key claims ES512.</summary>
        InnerAlgEs512,

        /// <summary>The inner JWS of an ES256 key claims RS256, another key type.</summary>
        InnerAlgRs256,

        /// <summary>The inner JWS object holds a member nested 65 levels deep.</summary>
        InnerJwsNestedTooDeep,

        /// <summary>The inner protected header holds a member nested 65 levels deep.</summary>
        InnerProtectedHeaderNestedTooDeep,

        /// <summary>The keyChange object holds a member nested 65 levels deep.</summary>
        KeyChangeObjectNestedTooDeep,

        /// <summary>The inner protected header repeats <c>url</c>, the outer URL first and newAccount's last.</summary>
        InnerUrlRepeatedLastIsAnother,
    }

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    [Theory]
    [InlineData(Refusal.InnerUrlIsAnother)]
    [InlineData(Refusal.AccountNamesTheOtherAccount)]
    [InlineData(Refusal.AccountNamesNone)]
    [InlineData(Refusal.OldKeyMissing)]
    [InlineData(Refusal.OldKeyIsTheOtherAccountsKey)]
    [InlineData(Refusal.OldKeyNotAJwk)]
    [InlineData(Refusal.InnerSignedByAnotherKey)]
    [InlineData(Refusal.InnerKidInsteadOfJwk)]
    [InlineData(Refusal.InnerAlgDoesNotFitTheNewKey)]
    [InlineData(Refusal.InnerAlgEs512)]
    [InlineData(Refusal.InnerAlgRs256)]
    [InlineData(Refusal.InnerJwsNestedTooDeep)]
    [InlineData(Refusal.InnerProtectedHeaderNestedTooDeep)]
    [InlineData(Refusal.KeyChangeObjectNestedTooDeep)]
    [InlineData(Refusal.InnerUrlRepeatedLastIsAnother)]
    public async Task A_refused_key_rollover_changes_no_key_binds_no_key_and_leaves_the_other_Account_alone(Refusal refusal)
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using AcmeTestClient other = new(harness);
        using var newKey = AcmeSigningKey.Es256();
        await client.RegisterAsync(cancellationToken);
        await other.RegisterAsync(cancellationToken);
        string before = await DatabaseState.OfAsync(harness, cancellationToken);
        int keyHistoryRows = await KeyHistoryRowsAsync(harness);

        AcmeResponse refused = await client.RollKeyAsync(
            newKey,
            cancellationToken,
            inner => ForgeInner(inner, refusal, client, other),
            outer => ForgeOuter(outer, refusal));

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(ExpectedProblem(refusal, client, other), refused.Body);
        Assert.Equal(before, await DatabaseState.OfAsync(harness, cancellationToken));
        Assert.Equal(keyHistoryRows, await KeyHistoryRowsAsync(harness));
        Assert.Empty(harness.AuditSink.Of(AuditEvents.AccountKeyRolledOver));

        // The old key still signs for the Account, the other Account's key still signs for it,
        // and the new key is no Account's.
        AcmeResponse asOldKey = await client.PostAsync(client.AccountUrl!, "", cancellationToken);
        AcmeResponse asOther = await other.PostAsync(other.AccountUrl!, "", cancellationToken);
        using AcmeTestClient asNewKey = new(harness, newKey);
        AcmeResponse lookedUp = await asNewKey.PostAsync(
            AcmeTestClient.NewAccountUrl,
            """{"onlyReturnExisting":true}""",
            cancellationToken);

        Assert.Equal(HttpStatusCode.OK, asOldKey.StatusCode);
        Assert.Equal(HttpStatusCode.OK, asOther.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, lookedUp.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:accountDoesNotExist","detail":"No Account is registered for this key. Register without onlyReturnExisting to create one.","status":400}""",
            lookedUp.Body);
        Assert.Equal(before, await DatabaseState.OfAsync(harness, cancellationToken));
    }

    [Fact]
    public async Task A_repeated_inner_url_is_read_as_its_last_occurrence_so_the_outer_URL_last_rolls_the_key_over()
    {
        // RFC 7515 §4: a recipient uses only the lexically last of duplicate header members. The
        // refusing side of this pin is InnerUrlRepeatedLastIsAnother above.
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using var newKey = AcmeSigningKey.Es256();
        await client.RegisterAsync(cancellationToken);

        AcmeResponse rolled = await client.RollKeyAsync(
            newKey,
            cancellationToken,
            inner => inner.ProtectedHeaderJson = RepeatedUrlHeader(inner, AcmeTestClient.NewAccountUrl, AcmeTestClient.KeyChangeUrl));
        using AcmeTestClient newClient = client.WithKey(harness, newKey);
        AcmeResponse asNewKey = await newClient.PostAsync(newClient.AccountUrl!, "", cancellationToken);

        Assert.Equal(HttpStatusCode.OK, rolled.StatusCode);
        Assert.Equal(HttpStatusCode.OK, asNewKey.StatusCode);
        Assert.Single(harness.AuditSink.Of(AuditEvents.AccountKeyRolledOver));
    }

    /// <summary>Turns the honest inner JWS into the refused one.</summary>
    private static void ForgeInner(JwsRequestBuilder inner, Refusal refusal, AcmeTestClient client, AcmeTestClient other)
    {
        switch (refusal)
        {
            case Refusal.InnerUrlIsAnother:
                inner.Url = AcmeTestClient.NewAccountUrl;
                break;
            case Refusal.AccountNamesTheOtherAccount:
                inner.Payload = $$"""{"account":"{{other.AccountUrl}}","oldKey":{{client.Key.Jwk}}}""";
                break;
            case Refusal.AccountNamesNone:
                inner.Payload = $$"""{"oldKey":{{client.Key.Jwk}}}""";
                break;
            case Refusal.OldKeyMissing:
                inner.Payload = $$"""{"account":"{{client.AccountUrl}}"}""";
                break;
            case Refusal.OldKeyIsTheOtherAccountsKey:
                inner.Payload = $$"""{"account":"{{client.AccountUrl}}","oldKey":{{other.Key.Jwk}}}""";
                break;
            case Refusal.OldKeyNotAJwk:
                inner.Payload = $$"""{"account":"{{client.AccountUrl}}","oldKey":"AQAB"}""";
                break;
            case Refusal.InnerSignedByAnotherKey:
                inner.SignWith = other.Key.Sign;
                break;
            case Refusal.InnerKidInsteadOfJwk:
                inner.JwkJson = null;
                inner.Kid = client.AccountUrl;
                break;
            case Refusal.InnerAlgDoesNotFitTheNewKey:
                inner.Algorithm = "ES384";
                break;
            case Refusal.InnerAlgEs512:
                inner.Algorithm = "ES512";
                break;
            case Refusal.InnerAlgRs256:
                inner.Algorithm = "RS256";
                break;
            case Refusal.InnerProtectedHeaderNestedTooDeep:
                inner.ProtectedHeaderJson =
                    $$"""{"alg":"{{inner.Algorithm}}","url":"{{inner.Url}}","x":{{Nested(TooDeep)}},"jwk":{{inner.JwkJson}}}""";
                break;
            case Refusal.KeyChangeObjectNestedTooDeep:
                inner.Payload = $$"""{"account":"{{client.AccountUrl}}","oldKey":{{client.Key.Jwk}},"x":{{Nested(TooDeep)}}}""";
                break;
            case Refusal.InnerUrlRepeatedLastIsAnother:
                inner.ProtectedHeaderJson = RepeatedUrlHeader(inner, AcmeTestClient.KeyChangeUrl, AcmeTestClient.NewAccountUrl);
                break;
            default:
                break;
        }
    }

    /// <summary>The outer JWS is the honest one, except where the inner JWS object it carries is what is wrong.</summary>
    private static void ForgeOuter(JwsRequestBuilder outer, Refusal refusal)
    {
        if (refusal is Refusal.InnerJwsNestedTooDeep)
        {
            outer.Payload = $$"""{"x":{{Nested(TooDeep)}},{{outer.Payload[1..]}}""";
        }
    }

    private static string ExpectedProblem(Refusal refusal, AcmeTestClient client, AcmeTestClient other) => refusal switch
    {
        Refusal.InnerUrlIsAnother or Refusal.InnerUrlRepeatedLastIsAnother => Malformed(
            $"The inner JWS 'url' ('{AcmeTestClient.NewAccountUrl}') does not match the outer JWS 'url' ('{AcmeTestClient.KeyChangeUrl}')."),
        Refusal.AccountNamesTheOtherAccount => Malformed(
            $"The keyChange object's 'account' ('{other.AccountUrl![..64]}...') is not the Account that signed the request ('{client.AccountUrl}')."),
        Refusal.AccountNamesNone => Malformed(
            $"The keyChange object's 'account' ('') is not the Account that signed the request ('{client.AccountUrl}')."),
        Refusal.OldKeyMissing or Refusal.OldKeyIsTheOtherAccountsKey or Refusal.OldKeyNotAJwk => Malformed(
            "The keyChange object's 'oldKey' is not the key the Account has now."),
        Refusal.InnerSignedByAnotherKey => Malformed("Inner JWS verification error"),
        Refusal.InnerKidInsteadOfJwk => Malformed(
            "The inner JWS of a key rollover takes the new key in 'jwk'; the Account is named in its payload, not in 'kid'."),
        Refusal.InnerAlgDoesNotFitTheNewKey => AlgDoesNotFit("ES384"),
        Refusal.InnerAlgEs512 => AlgDoesNotFit("ES512"),
        Refusal.InnerAlgRs256 => AlgDoesNotFit("RS256"),
        Refusal.InnerJwsNestedTooDeep => Malformed(
            "The inner JWS must be a flattened JWS JSON object with 'protected', 'payload' and 'signature'."),
        Refusal.InnerProtectedHeaderNestedTooDeep => Malformed("The JWS protected header is not a JSON object."),
        _ => Malformed("The request payload is not the JSON object this resource takes."),
    };

    private static string AlgDoesNotFit(string algorithm) =>
        $$"""{"type":"urn:ietf:params:acme:error:badSignatureAlgorithm","detail":"JWS signature algorithm '{{algorithm}}' does not match the key; use 'ES256'.","status":400,"algorithms":["RS256","ES256","ES384","ES512","ML-DSA-44","ML-DSA-65","ML-DSA-87"]}""";

    private static string Malformed(string detail) =>
        $$"""{"type":"urn:ietf:params:acme:error:malformed","detail":"{{detail}}","status":400}""";

    /// <summary>The inner protected header with <c>url</c> twice, <paramref name="first"/> then <paramref name="last"/>.</summary>
    private static string RepeatedUrlHeader(JwsRequestBuilder inner, string first, string last) =>
        $$"""{"alg":"{{inner.Algorithm}}","url":"{{first}}","url":"{{last}}","jwk":{{inner.JwkJson}}}""";

    /// <summary>A JSON array nested <paramref name="depth"/> deep.</summary>
    private static string Nested(int depth) => new string('[', depth) + new string(']', depth);

    private static async Task<int> KeyHistoryRowsAsync(AcmeServerHarness harness)
    {
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();

        return await scope.ServiceProvider.GetRequiredService<AcmeDbContext>().AccountKeyHistory
            .CountAsync(TestContext.Current.CancellationToken);
    }
}
