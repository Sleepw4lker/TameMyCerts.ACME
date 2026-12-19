using System.Net;
using System.Text.Json.Nodes;
using TameMyCerts.Acme.Domain.Tests.Accounts;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// Account key rollover (RFC 8555 §7.3.5): a client replaces the key its Account is, and from
/// then on only the new key is honoured. Asserted on what each key can do afterwards.
/// </summary>
public sealed class KeyRolloverTests
{
    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    private static string Malformed(string detail) =>
        $$"""{"type":"urn:ietf:params:acme:error:malformed","detail":"{{detail}}","status":400}""";

    [Fact]
    public async Task Rolls_the_Account_over_to_the_new_key_and_the_old_key_is_no_longer_honoured()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient oldClient = new(harness);
        using var newKey = AcmeSigningKey.Es256();
        AcmeResponse registered = await oldClient.RegisterAsync(
            TestContext.Current.CancellationToken,
            """{"contact":["mailto:admin@example.test"]}""");

        AcmeResponse rolled = await oldClient.RollKeyAsync(newKey, TestContext.Current.CancellationToken);
        using AcmeTestClient newClient = oldClient.WithKey(harness, newKey);
        AcmeResponse asNewKey = await newClient.PostAsync(newClient.AccountUrl!, "", TestContext.Current.CancellationToken);
        AcmeResponse asOldKey = await oldClient.PostAsync(oldClient.AccountUrl!, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, rolled.StatusCode);
        Assert.Equal("application/json", rolled.ContentType);
        Assert.Equal(registered.Body, rolled.Body);
        Assert.Equal(HttpStatusCode.OK, asNewKey.StatusCode);
        Assert.Equal(registered.Body, asNewKey.Body);
        Assert.Equal(HttpStatusCode.BadRequest, asOldKey.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:malformed","detail":"JWS verification error","status":400}""",
            asOldKey.Body);
    }

    [Fact]
    public async Task The_new_key_may_be_of_another_type_than_the_old_one()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient oldClient = new(harness);
        using var newKey = AcmeSigningKey.Rs256();
        await oldClient.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse rolled = await oldClient.RollKeyAsync(newKey, TestContext.Current.CancellationToken);
        using AcmeTestClient newClient = oldClient.WithKey(harness, newKey);
        AcmeResponse order = await newClient.NewOrderAsync(
            """{"identifiers":[{"type":"dns","value":"www.example.test"}]}""",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, rolled.StatusCode);
        Assert.Equal(HttpStatusCode.Created, order.StatusCode);
    }

    [Fact]
    public async Task The_old_key_is_free_to_register_an_Account_of_its_own_afterwards()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient oldClient = new(harness);
        using var newKey = AcmeSigningKey.Es256();
        AcmeResponse registered = await oldClient.RegisterAsync(TestContext.Current.CancellationToken);
        await oldClient.RollKeyAsync(newKey, TestContext.Current.CancellationToken);

        oldClient.AccountUrl = null;
        AcmeResponse again = await oldClient.RegisterAsync(TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, again.StatusCode);
        Assert.NotEqual(registered.Location, again.Location);
    }

    [Fact]
    public async Task A_key_that_is_another_Account_already_is_refused_with_409_and_that_Account_in_Location()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient alice = new(harness);
        using AcmeTestClient bob = new(harness);
        await alice.RegisterAsync(TestContext.Current.CancellationToken);
        await bob.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse refused = await alice.RollKeyAsync(bob.Key, TestContext.Current.CancellationToken);
        AcmeResponse stillAlice = await alice.PostAsync(alice.AccountUrl!, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Conflict, refused.StatusCode);
        Assert.Equal(bob.AccountUrl, refused.Location);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:malformed","detail":"The new key is already the key of another Account, named in the Location header.","status":409}""",
            refused.Body);
        Assert.Equal(HttpStatusCode.OK, stillAlice.StatusCode);
    }

    [Fact]
    public async Task Refuses_a_new_key_that_is_the_key_the_Account_has_already()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse refused = await client.RollKeyAsync(client.Key, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(Malformed("The new key in the inner JWS is the key the Account has already."), refused.Body);
    }

    [Fact]
    public async Task Refuses_a_new_RSA_key_whose_primes_are_close_enough_for_Fermat_s_method_and_keeps_the_old_key()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using var newKey = AcmeSigningKey.Es256();
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse refused = await client.RollKeyAsync(
            newKey,
            TestContext.Current.CancellationToken,
            inner => inner.JwkJson = WeakRsaKeys.Jwk(WeakRsaKeys.FermatWeak()));
        AcmeResponse stillOld = await client.PostAsync(client.AccountUrl!, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:badPublicKey","detail":"The Account key's modulus has two prime factors close enough together to be found by Fermat's method; generate a new key.","status":400}""",
            refused.Body);
        Assert.Equal(HttpStatusCode.OK, stillOld.StatusCode);
    }

    [Fact]
    public async Task Refuses_a_new_RSA_key_with_a_small_prime_factor()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using var newKey = AcmeSigningKey.Es256();
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse refused = await client.RollKeyAsync(
            newKey,
            TestContext.Current.CancellationToken,
            inner => inner.JwkJson = WeakRsaKeys.Jwk(WeakRsaKeys.ModulusWithFactor(751)));

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:badPublicKey","detail":"The Account key's modulus has the small prime factor 751; generate a new key.","status":400}""",
            refused.Body);
    }

    [Theory]
    [InlineData(2047, "AQAB", "RSA keys must be at least 2048 bits.")]
    [InlineData(2048, "Aw", "The RSA public exponent must be at least 65537.")]
    public async Task Refuses_a_new_RSA_key_below_the_Account_key_floors_with_badPublicKey_and_keeps_the_old_key(
        int modulusBits,
        string exponent,
        string detail)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using var newKey = AcmeSigningKey.Es256();
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        string before = await DatabaseState.OfAsync(harness, TestContext.Current.CancellationToken);

        AcmeResponse refused = await client.RollKeyAsync(
            newKey,
            TestContext.Current.CancellationToken,
            inner => inner.JwkJson = WeakRsaKeys.Jwk(WeakRsaKeys.ModulusOfBits(modulusBits), exponent));
        string after = await DatabaseState.OfAsync(harness, TestContext.Current.CancellationToken);
        AcmeResponse stillOld = await client.PostAsync(client.AccountUrl!, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            $$"""{"type":"urn:ietf:params:acme:error:badPublicKey","detail":"{{detail}}","status":400}""",
            refused.Body);
        Assert.Equal(before, after);
        Assert.Equal(HttpStatusCode.OK, stillOld.StatusCode);
    }

    [Theory]
    [InlineData("")]
    [InlineData("{}")]
    [InlineData("[1]")]
    [InlineData("not json")]
    public async Task Refuses_a_payload_that_is_not_an_inner_JWS(string payload)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse refused = await client.PostAsync(AcmeTestClient.KeyChangeUrl, payload, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            Malformed("The inner JWS must be a flattened JWS JSON object with 'protected', 'payload' and 'signature'."),
            refused.Body);
    }

    [Fact]
    public async Task A_nonce_in_the_inner_JWS_is_tolerated_and_left_unspent_since_refusing_it_would_fail_a_client_over_a_header_never_needed()
    {
        // RFC 8555 §7.3.5 says the inner JWS must not carry a nonce, and no target client is known
        // to put one there. Refusing one anyway would fail such a client for a header the ACME
        // Server never needed — the outer request is what spent a nonce — so it is ignored and
        // the nonce stays good. Tolerance, not a client accommodation.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using var newKey = AcmeSigningKey.Es256();
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        string nonce = await client.NewNonceAsync(TestContext.Current.CancellationToken);

        AcmeResponse rolled = await client.RollKeyAsync(
            newKey,
            TestContext.Current.CancellationToken,
            inner => inner.Nonce = nonce);
        using AcmeTestClient newClient = client.WithKey(harness, newKey);
        AcmeResponse withThatNonce = await newClient.PostAsync(
            newClient.AccountUrl!,
            "",
            TestContext.Current.CancellationToken,
            outer => outer.Nonce = nonce);

        Assert.Equal(HttpStatusCode.OK, rolled.StatusCode);
        Assert.Equal(HttpStatusCode.OK, withThatNonce.StatusCode);
    }

    [Fact]
    public async Task Refuses_a_new_key_whose_jwk_carries_a_private_key_member_with_badPublicKey_and_keeps_the_old_key()
    {
        // RFC 7515 §4.1.3: the inner 'jwk' is the public key. One that carries its private half
        // has been disclosed, and does not become the Account's key.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using var newKey = AcmeSigningKey.Rs256();
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        JsonObject jwk = JsonNode.Parse(newKey.Jwk)!.AsObject();
        jwk["qi"] = "AQAB";

        AcmeResponse refused = await client.RollKeyAsync(
            newKey,
            TestContext.Current.CancellationToken,
            inner => inner.JwkJson = jwk.ToJsonString());
        AcmeResponse stillOld = await client.PostAsync(client.AccountUrl!, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(BadPublicKey(PrivateMemberDetail("qi")), refused.Body);
        Assert.Equal(HttpStatusCode.OK, stillOld.StatusCode);
    }

    [Fact]
    public async Task Refuses_an_oldKey_that_carries_a_private_key_member_with_badPublicKey_and_keeps_the_old_key()
    {
        // The keyChange object's 'oldKey' is a JWK too, held to the same rule as every other.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using var newKey = AcmeSigningKey.Es256();
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        JsonObject oldKey = JsonNode.Parse(client.Key.Jwk)!.AsObject();
        oldKey["d"] = "AQAB";

        AcmeResponse refused = await client.RollKeyAsync(
            newKey,
            TestContext.Current.CancellationToken,
            inner => inner.Payload = $$"""{"account":"{{client.AccountUrl}}","oldKey":{{oldKey.ToJsonString()}}}""");
        AcmeResponse stillOld = await client.PostAsync(client.AccountUrl!, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(BadPublicKey(PrivateMemberDetail("d")), refused.Body);
        Assert.Equal(HttpStatusCode.OK, stillOld.StatusCode);
    }

    private static string BadPublicKey(string detail) =>
        $$"""{"type":"urn:ietf:params:acme:error:badPublicKey","detail":"{{detail}}","status":400}""";

    private static string PrivateMemberDetail(string member) =>
        $"The JWK carries the private key member '{member}'; send the public key alone, and generate a new key, since this one has been disclosed.";

    [Fact]
    public async Task Refuses_an_inner_payload_that_is_not_a_keyChange_object()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using var newKey = AcmeSigningKey.Es256();
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse refused = await client.RollKeyAsync(
            newKey,
            TestContext.Current.CancellationToken,
            inner => inner.Payload = "[1]");

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(Malformed("The request payload is not the JSON object this resource takes."), refused.Body);
    }

    [Fact]
    public async Task The_outer_request_must_be_the_Accounts_own_by_kid()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using var newKey = AcmeSigningKey.Es256();
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse refused = await client.RollKeyAsync(
            newKey,
            TestContext.Current.CancellationToken,
            configureOuter: outer =>
            {
                outer.Kid = null;
                outer.JwkJson = client.Key.Jwk;
            });

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            Malformed("This resource takes the Account's URL in 'kid'; 'jwk' is for registering a key."),
            refused.Body);
    }

    [Theory]
    [InlineData("none")]
    [InlineData("HS256")]
    [InlineData("EdDSA")]
    public async Task Refuses_an_inner_JWS_signed_with_an_algorithm_the_ACME_Server_does_not_support_and_keeps_the_old_key(string algorithm)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using var newKey = AcmeSigningKey.Es256();
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse refused = await client.RollKeyAsync(
            newKey,
            TestContext.Current.CancellationToken,
            inner => inner.Algorithm = algorithm);
        AcmeResponse stillOld = await client.PostAsync(client.AccountUrl!, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            $$"""{"type":"urn:ietf:params:acme:error:badSignatureAlgorithm","detail":"JWS signature algorithm '{{algorithm}}' is not supported.","status":400,"algorithms":["RS256","ES256","ES384","ES512","ML-DSA-44","ML-DSA-65","ML-DSA-87"]}""",
            refused.Body);
        Assert.Equal(HttpStatusCode.OK, stillOld.StatusCode);
    }

    [Fact]
    public async Task A_deactivated_Account_cannot_roll_its_key_over_and_the_new_key_stays_free()
    {
        // RFC 8555 §7.3.6: nothing a deactivated Account's key signs is honoured, keyChange included.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using var newKey = AcmeSigningKey.Es256();
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await client.PostAsync(client.AccountUrl!, """{"status":"deactivated"}""", TestContext.Current.CancellationToken);

        AcmeResponse refused = await client.RollKeyAsync(newKey, TestContext.Current.CancellationToken);
        using AcmeTestClient newClient = new(harness, newKey);
        AcmeResponse lookedUp = await newClient.PostAsync(
            AcmeTestClient.NewAccountUrl,
            """{"onlyReturnExisting":true}""",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:unauthorized","detail":"The Account is deactivated.","status":403}""",
            refused.Body);
        Assert.Equal(HttpStatusCode.BadRequest, lookedUp.StatusCode);
        Assert.Contains("accountDoesNotExist", lookedUp.Body, StringComparison.Ordinal);
    }
}
