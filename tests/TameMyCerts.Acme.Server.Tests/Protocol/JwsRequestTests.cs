using System.Buffers.Text;
using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Protocol;

/// <summary>
/// The shape every signed request must have (RFC 8555 §6.2), proven at the one resource every
/// client reaches first. Each refusal is a problem document a client can show its user.
/// </summary>
public sealed class JwsRequestTests
{
    private const string NotBase64Url =
        "'protected', 'payload' and 'signature' must be base64url, unpadded and without white space (RFC 7515 §2).";

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    private static string Malformed(string detail) =>
        $$"""{"type":"urn:ietf:params:acme:error:malformed","detail":"{{detail}}","status":400}""";

    [Theory]
    [InlineData(null)]
    [InlineData("application/json")]
    [InlineData("text/plain")]
    public async Task Refuses_any_content_type_but_jose_json_with_415(string? contentType)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.ContentType = contentType);

        Assert.Equal(HttpStatusCode.UnsupportedMediaType, response.StatusCode);
        Assert.Equal("application/problem+json", response.ContentType);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:malformed","detail":"Content-Type must be application/jose+json.","status":415}""",
            response.Body);
        Assert.NotNull(response.ReplayNonce);
    }

    [Fact]
    public async Task Accepts_a_charset_parameter_on_the_content_type()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.ContentType = "application/jose+json; charset=utf-8");

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("null")]
    [InlineData("[]")]
    [InlineData("""{"payload":"","signature":""}""")]
    [InlineData("""{"protected":"","signature":""}""")]
    [InlineData("""{"protected":"","payload":""}""")]
    public async Task Refuses_a_body_that_is_not_a_flattened_JWS(string body)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.RawBody = body);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            Malformed("The request body must be a flattened JWS JSON object with 'protected', 'payload' and 'signature'."),
            response.Body);
    }

    [Fact]
    public async Task Refuses_an_unprotected_header()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.EditEnvelope = envelope => envelope["header"] = new JsonObject());

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(Malformed("The JWS must not carry an unprotected 'header'."), response.Body);
    }

    [Theory]
    [InlineData("""["b64"]""")]
    [InlineData("[]")]
    [InlineData("null")]
    [InlineData("\"b64\"")]
    public async Task Refuses_a_protected_header_that_carries_crit_without_using_up_its_nonce(string crit)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        string nonce = await client.NewNonceAsync(TestContext.Current.CancellationToken);

        AcmeResponse refused = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request =>
            {
                request.Nonce = nonce;
                request.CritJson = crit;
            });
        AcmeResponse retried = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.Nonce = nonce);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            Malformed("The JWS protected header must not carry 'crit': the ACME Server supports no JWS extensions."),
            refused.Body);
        Assert.Equal(HttpStatusCode.Created, retried.StatusCode);
    }

    [Theory]
    [InlineData("protected")]
    [InlineData("payload")]
    [InlineData("signature")]
    public async Task Refuses_a_part_that_is_not_base64url(string part)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.EditEnvelope = envelope => envelope[part] = "not+base64/url=");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(Malformed(NotBase64Url), response.Body);
    }

    /// <summary>
    /// RFC 7515 §2 and RFC 8555 §6.1: no trailing '=' and no white space, which the platform's
    /// base64url decoder would otherwise skip. The payload "{}" encodes to "e30", which one '='
    /// pads; the signature is 86 characters, which two do.
    /// </summary>
    [Theory]
    [InlineData("protected", "", " ")]
    [InlineData("protected", "\n", "")]
    [InlineData("payload", "", "=")]
    [InlineData("payload", "\t", "")]
    [InlineData("signature", "", "==")]
    [InlineData("signature", "", "\r\n")]
    public async Task Refuses_a_part_with_padding_or_white_space(string part, string prefix, string suffix)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.EditEnvelope = envelope => envelope[part] = prefix + envelope[part]!.GetValue<string>() + suffix);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(Malformed(NotBase64Url), response.Body);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not json")]
    [InlineData("null")]
    [InlineData("[]")]
    public async Task Refuses_a_protected_header_that_is_not_a_JSON_object(string header)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.EditEnvelope = envelope =>
                envelope["protected"] = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(header)));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(Malformed("The JWS protected header is not a JSON object."), response.Body);
    }

    [Fact]
    public async Task Refuses_a_header_that_carries_both_jwk_and_kid()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.Kid = AcmeServerHarness.BaseUrl + "/acme/account/AAAAAAAAAAAAAAAAAAAAAA");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(Malformed("The JWS protected header must carry either 'jwk' or 'kid', not both."), response.Body);
    }

    [Fact]
    public async Task Refuses_a_header_that_carries_neither_jwk_nor_kid()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.JwkJson = null);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(Malformed("The JWS protected header must carry either 'jwk' or 'kid'."), response.Body);
    }

    [Fact]
    public async Task Refuses_a_signature_that_does_not_verify()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.SignWith = input =>
            {
                byte[] signature = client.Key.Sign(input);
                signature[0] ^= 0xFF;

                return signature;
            });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(Malformed("JWS verification error"), response.Body);
    }

    [Fact]
    public async Task Refuses_a_header_without_a_url()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.Url = null);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(Malformed("The JWS protected header has no 'url'."), response.Body);
    }

    [Theory]
    [InlineData("https://acme.example.test/acme/new-order")]
    [InlineData("https://other.example.test/acme/new-account")]
    [InlineData("http://acme.example.test/acme/new-account")]
    [InlineData("/acme/new-account")]
    public async Task Refuses_a_url_that_is_not_the_request_URL(string url)
    {
        // The signed URL binds the request to this resource on this ACME Server; a request
        // captured for one resource cannot be replayed against another.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.Url = url);

        // RFC 8555 §6.4: "the server MUST reject the request as unauthorized".
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(
            $$"""{"type":"urn:ietf:params:acme:error:unauthorized","detail":"JWS 'url' ('{{url}}') does not match the request URL ('https://acme.example.test/acme/new-account').","status":403}""",
            response.Body);
    }

    [Fact]
    public async Task A_url_that_is_not_the_request_URL_still_uses_up_its_nonce()
    {
        // The order of checks is unchanged: the nonce is spent before the url is compared.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        string nonce = await client.NewNonceAsync(TestContext.Current.CancellationToken);

        AcmeResponse mismatched = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request =>
            {
                request.Nonce = nonce;
                request.Url = "https://acme.example.test/acme/new-order";
            });
        AcmeResponse replayed = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.Nonce = nonce);

        Assert.Equal(HttpStatusCode.Forbidden, mismatched.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, replayed.StatusCode);
        Assert.Contains("badNonce", replayed.Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_url_that_is_not_the_request_URL_counts_against_the_verification_failure_limit()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:VerificationFailure:PermitLimit", "1");
        using AcmeTestClient client = new(harness);

        AcmeResponse first = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.Url = "https://acme.example.test/acme/new-order");
        AcmeResponse second = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.Url = "https://acme.example.test/acme/new-order");

        Assert.Equal(HttpStatusCode.Forbidden, first.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, second.StatusCode);
    }

    [Fact]
    public async Task Echoes_no_more_than_64_characters_of_a_value_it_refuses()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        string enormous = new('x', 10_000);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.Nonce = enormous);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains($"{new string('x', 64)}...", response.Body);
        Assert.DoesNotContain(new string('x', 65), response.Body);
        Assert.True(response.Body.Length < 300);
    }

    [Theory]
    [InlineData("none", "ES256", HttpStatusCode.Created)]
    [InlineData("ES256", "none", HttpStatusCode.BadRequest)]
    public async Task A_repeated_alg_is_read_as_its_last_occurrence_and_the_signature_covers_the_header_as_sent(
        string first,
        string last,
        HttpStatusCode expected)
    {
        // RFC 7515 §4: a recipient either rejects duplicate header members or uses only the
        // lexically last one. The ACME Server does the latter, and acts on nothing but what it read.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.ProtectedHeaderJson = $$"""{"alg":"{{first}}","alg":"{{last}}","nonce":"{{request.Nonce}}","url":"{{request.Url}}","jwk":{{request.JwkJson}}}""");

        Assert.Equal(expected, response.StatusCode);

        if (expected is HttpStatusCode.BadRequest)
        {
            Assert.Equal(
                """{"type":"urn:ietf:params:acme:error:badSignatureAlgorithm","detail":"JWS signature algorithm 'none' is not supported.","status":400,"algorithms":["RS256","ES256","ES384","ES512","ML-DSA-44","ML-DSA-65","ML-DSA-87"]}""",
                response.Body);
        }
    }

    [Fact]
    public async Task A_repeated_url_is_read_as_its_last_occurrence()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse lastIsTheRequestUrl = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.ProtectedHeaderJson = $$"""{"alg":"ES256","nonce":"{{request.Nonce}}","url":"{{AcmeTestClient.NewOrderUrl}}","url":"{{request.Url}}","jwk":{{request.JwkJson}}}""");
        AcmeResponse lastIsAnother = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.ProtectedHeaderJson = $$"""{"alg":"ES256","nonce":"{{request.Nonce}}","url":"{{request.Url}}","url":"{{AcmeTestClient.NewOrderUrl}}","jwk":{{request.JwkJson}}}""");

        Assert.Equal(HttpStatusCode.Created, lastIsTheRequestUrl.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, lastIsAnother.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:unauthorized","detail":"JWS 'url' ('https://acme.example.test/acme/new-order') does not match the request URL ('https://acme.example.test/acme/new-account').","status":403}""",
            lastIsAnother.Body);
    }

    [Fact]
    public async Task A_repeated_nonce_spends_its_last_occurrence_and_no_other()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        string shadowed = await client.NewNonceAsync(TestContext.Current.CancellationToken);
        string spent = await client.NewNonceAsync(TestContext.Current.CancellationToken);

        AcmeResponse accepted = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.ProtectedHeaderJson = $$"""{"alg":"ES256","nonce":"{{shadowed}}","nonce":"{{spent}}","url":"{{request.Url}}","jwk":{{request.JwkJson}}}""");
        AcmeResponse replayed = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.Nonce = spent);
        AcmeResponse shadowedStillGood = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.Nonce = shadowed);

        Assert.Equal(HttpStatusCode.Created, accepted.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, replayed.StatusCode);
        Assert.Contains("\"type\":\"urn:ietf:params:acme:error:badNonce\"", replayed.Body, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.OK, shadowedStillGood.StatusCode);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_repeated_kid_names_the_Account_of_its_last_occurrence(bool lastIsTheAccount)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        const string unknown = AcmeServerHarness.BaseUrl + "/acme/account/AAAAAAAAAAAAAAAAAAAAAA";
        string first = lastIsTheAccount ? unknown : client.AccountUrl!;
        string last = lastIsTheAccount ? client.AccountUrl! : unknown;

        AcmeResponse response = await client.PostAsync(
            client.AccountUrl!,
            "",
            TestContext.Current.CancellationToken,
            request => request.ProtectedHeaderJson =
                $$"""{"alg":"ES256","nonce":"{{request.Nonce}}","url":"{{request.Url}}","kid":"{{first}}","kid":"{{last}}"}""");

        if (lastIsTheAccount)
        {
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }
        else
        {
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            Assert.Equal(
                $$"""{"type":"urn:ietf:params:acme:error:accountDoesNotExist","detail":"No Account exists at '{{unknown}}'.","status":400}""",
                response.Body);
        }
    }

    [Fact]
    public async Task The_signature_covers_a_repeated_member_that_is_not_read()
    {
        // The signing input is the protected header exactly as it was sent, so the occurrence a
        // last-wins parser passes over cannot be altered either.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request =>
            {
                string signed = $$"""{"alg":"ES256","nonce":"{{request.Nonce}}","url":"{{AcmeTestClient.NewOrderUrl}}","url":"{{request.Url}}","jwk":{{request.JwkJson}}}""";
                request.ProtectedHeaderJson = signed;
                request.EditEnvelope = envelope => envelope["protected"] = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(
                    signed.Replace(AcmeTestClient.NewOrderUrl, AcmeTestClient.DirectoryUrl, StringComparison.Ordinal)));
            });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(Malformed("JWS verification error"), response.Body);
    }

    [Theory]
    [InlineData(false, true, HttpStatusCode.BadRequest)]
    [InlineData(true, false, HttpStatusCode.Created)]
    public async Task A_repeated_payload_member_is_read_as_its_last_occurrence(bool first, bool last, HttpStatusCode expected)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            $$"""{"onlyReturnExisting":{{(first ? "true" : "false")}},"onlyReturnExisting":{{(last ? "true" : "false")}}}""",
            TestContext.Current.CancellationToken);

        // onlyReturnExisting set last asks only to look the key up, and no Account has it yet.
        Assert.Equal(expected, response.StatusCode);
        Assert.Equal(expected is HttpStatusCode.BadRequest, response.Body.Contains("accountDoesNotExist", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("alg", "256")]
    [InlineData("alg", "true")]
    [InlineData("alg", """["ES256"]""")]
    [InlineData("nonce", "12345")]
    [InlineData("nonce", """{"value":"x"}""")]
    [InlineData("url", "false")]
    [InlineData("url", """["https://acme.example.test/acme/new-account"]""")]
    [InlineData("kid", "1")]
    [InlineData("kid", """{"url":"https://acme.example.test/acme/account/AAAAAAAAAAAAAAAAAAAAAA"}""")]
    public async Task Refuses_a_header_member_that_is_not_a_string_without_using_up_its_nonce(string member, string value)
    {
        // RFC 7515 §4.1.1 and RFC 8555 §6.4 to §6.5 make each of these a string. One that is not
        // does not parse as the protected header at all, so nothing in it is acted on.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        string nonce = await client.NewNonceAsync(TestContext.Current.CancellationToken);

        AcmeResponse refused = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request =>
            {
                JsonObject header = new()
                {
                    ["alg"] = request.Algorithm,
                    ["nonce"] = nonce,
                    ["url"] = request.Url,
                    ["jwk"] = JsonNode.Parse(request.JwkJson!),
                };
                header[member] = JsonNode.Parse(value);
                request.ProtectedHeaderJson = header.ToJsonString();
            });
        AcmeResponse retried = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.Nonce = nonce);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(Malformed("The JWS protected header is not a JSON object."), refused.Body);
        Assert.Equal(HttpStatusCode.Created, retried.StatusCode);
    }

    [Theory]
    [InlineData("\"AQAB\"")]
    [InlineData("[]")]
    [InlineData("42")]
    [InlineData("true")]
    public async Task Refuses_a_jwk_that_is_not_a_JSON_object_with_badPublicKey(string jwk)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.JwkJson = jwk);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:badPublicKey","detail":"The JWK is not a JSON object.","status":400}""",
            response.Body);
    }

    [Theory]
    [InlineData("ES256", "d")]
    [InlineData("RS256", "d")]
    [InlineData("RS256", "p")]
    public async Task Refuses_a_jwk_that_carries_private_key_members_with_badPublicKey_and_registers_nothing(string algorithm, string member)
    {
        // RFC 7515 §4.1.3: 'jwk' is the public key. A client that embeds its private key has
        // disclosed it, so the key must not become an Account; Boulder refuses it as not public.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness, AcmeSigningKey.For(algorithm));
        JsonObject jwk = JsonNode.Parse(client.Key.Jwk)!.AsObject();
        jwk[member] = "AQAB";

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.JwkJson = jwk.ToJsonString());
        AcmeResponse publicOnly = await client.PostAsync(AcmeTestClient.NewAccountUrl, "{}", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("\"type\":\"urn:ietf:params:acme:error:badPublicKey\"", response.Body);
        Assert.Null(response.Location);
        Assert.Equal(HttpStatusCode.Created, publicOnly.StatusCode);
    }

    /// <summary>A JSON array nested <paramref name="depth"/> deep.</summary>
    private static string Nested(int depth) => new string('[', depth) + new string(']', depth);

    [Theory]
    [InlineData(65)]
    [InlineData(10_000)]
    public async Task A_payload_nested_deeper_than_the_parser_reads_is_malformed_not_a_server_error(int depth)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            $$"""{"contact":{{Nested(depth)}}}""",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(Malformed("The request payload is not the JSON object this resource takes."), response.Body);
    }

    [Theory]
    [InlineData(65)]
    [InlineData(10_000)]
    public async Task A_protected_header_nested_deeper_than_the_parser_reads_is_malformed_not_a_server_error(int depth)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.ProtectedHeaderJson = $$"""{"alg":"ES256","nonce":"{{request.Nonce}}","url":"{{request.Url}}","x":{{Nested(depth)}},"jwk":{{request.JwkJson}}}""");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(Malformed("The JWS protected header is not a JSON object."), response.Body);
    }

    [Theory]
    [InlineData(65)]
    [InlineData(10_000)]
    public async Task A_body_nested_deeper_than_the_parser_reads_is_malformed_not_a_server_error(int depth)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.RawBody = $$"""{"x":{{Nested(depth)}},{{request.BuildJson()[1..]}}""");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            Malformed("The request body must be a flattened JWS JSON object with 'protected', 'payload' and 'signature'."),
            response.Body);
    }

    [Theory]
    [InlineData("alg")]
    [InlineData("nonce")]
    [InlineData("url")]
    [InlineData("kid")]
    public async Task Refuses_a_header_member_holding_an_unpaired_surrogate_escape_without_using_up_its_nonce(string member)
    {
        // The parser does not check escaped surrogates until the string is read; reading it for
        // the header throws, and that has to be the malformed answer, not a server error.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        string nonce = await client.NewNonceAsync(TestContext.Current.CancellationToken);

        AcmeResponse refused = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request =>
            {
                Dictionary<string, string> members = new()
                {
                    ["alg"] = "\"" + request.Algorithm + "\"",
                    ["nonce"] = "\"" + nonce + "\"",
                    ["url"] = "\"" + request.Url + "\"",
                };
                members[member] = member is "kid"
                    ? "\"https://acme.example.test/acme/account/\\uD800\""
                    : members[member][..^1] + "\\uDC00\"";
                request.ProtectedHeaderJson =
                    "{" + string.Join(",", members.Select(pair => $"\"{pair.Key}\":{pair.Value}")) + ",\"jwk\":" + request.JwkJson + "}";
            });
        AcmeResponse retried = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.Nonce = nonce);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(Malformed("The JWS protected header is not a JSON object."), refused.Body);
        Assert.Equal(HttpStatusCode.Created, retried.StatusCode);
    }
}
