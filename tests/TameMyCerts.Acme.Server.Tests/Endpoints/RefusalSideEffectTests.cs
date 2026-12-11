using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// A request a rate limit, the Identifier cap or the JWS parser refuses changes nothing (RFC 8555
/// §6.6, §7.4): no Account, Order, Authorization, Challenge or Account Key History row is written,
/// no Validation is queued, and no permit or nonce is spent that the refusal does not account for.
/// And a flattened JWS that repeats one of its own members is read as its last occurrence, the
/// choice RFC 7515 §4 leaves a recipient for a repeated header member, and verified over exactly
/// that.
/// </summary>
public sealed class RefusalSideEffectTests
{
    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    private static string Malformed(string detail) =>
        $$"""{"type":"urn:ietf:params:acme:error:malformed","detail":"{{detail}}","status":400}""";

    private static Task<string> StateAsync(AcmeServerHarness harness) =>
        DatabaseState.OfAsync(harness, TestContext.Current.CancellationToken);

    private static Task<AcmeResponse> OrderAsync(AcmeTestClient client, string dnsName) =>
        client.NewOrderAsync(
            $$"""{"identifiers":[{"type":"dns","value":"{{dnsName}}"}]}""",
            TestContext.Current.CancellationToken);

    private static Task<AcmeResponse> OrderOfAsync(AcmeTestClient client, IEnumerable<string> dnsNames) =>
        client.NewOrderAsync(
            $$"""{"identifiers":[{{string.Join(",", dnsNames.Select(name => $$"""{"type":"dns","value":"{{name}}"}"""))}}]}""",
            TestContext.Current.CancellationToken);

    private static IEnumerable<string> Names(string prefix, int count) =>
        Enumerable.Range(0, count).Select(index => $"{prefix}{index}.example.test");

    /// <summary>A POST whose body is not a JWS at all: one verification failure, and nothing else.</summary>
    private static async Task<AcmeResponse> PostGarbageAsync(AcmeServerHarness harness)
    {
        using HttpClient http = harness.CreateClient();
        using StringContent body = new("{\"not\":\"a jws\"}", Encoding.UTF8, JwsRequestBuilder.JoseContentType);
        HttpResponseMessage response = await http.PostAsync(AcmeTestClient.NewOrderUrl, body, TestContext.Current.CancellationToken);

        return new AcmeResponse(response, await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    /// <summary>A newAccount request signed with the nonce given, as the client would retry it.</summary>
    private static Task<AcmeResponse> RegisterWithAsync(AcmeTestClient client, string nonce) =>
        client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.Nonce = nonce);

    [Fact]
    public async Task A_newAccount_the_limit_refuses_writes_no_Account()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:NewAccount:PermitLimit", "1");
        using AcmeTestClient first = new(harness);
        using AcmeTestClient second = new(harness);
        await first.RegisterAsync(TestContext.Current.CancellationToken);
        string before = await StateAsync(harness);

        AcmeResponse refused = await second.RegisterAsync(TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.Null(refused.Location);
        Assert.Equal(before, await StateAsync(harness));
    }

    [Fact]
    public async Task A_newOrder_the_limit_refuses_writes_no_Order_and_no_Authorization()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:NewOrder:PermitLimit", "1");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await OrderAsync(client, "one.example.test");
        string before = await StateAsync(harness);

        AcmeResponse refused = await OrderAsync(client, "two.example.test");

        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.Null(refused.Location);
        Assert.Equal(before, await StateAsync(harness));
    }

    [Fact]
    public async Task A_newOrder_the_Identifier_budget_refuses_writes_no_Order_and_no_Authorization()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:NewOrderIdentifiers:PermitLimit", "100");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await OrderOfAsync(client, Names("a", 100));
        string before = await StateAsync(harness);

        AcmeResponse refused = await OrderAsync(client, "b0.example.test");

        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.Null(refused.Location);
        Assert.Equal(before, await StateAsync(harness));
    }

    [Fact]
    public async Task A_newOrder_the_failed_Validation_limit_refuses_writes_nothing_and_spends_no_other_permit()
    {
        // One newOrder permit and one Identifier permit are left after the failing Order: the
        // refusal takes neither, so the Order after it still fits.
        using AcmeServerHarness harness = Harness()
            .WithList("Acme:Validation:RetryDelays")
            .WithSetting("Acme:RateLimiting:FailedValidation:PermitLimit", "1")
            .WithSetting("Acme:RateLimiting:NewOrder:PermitLimit", "3")
            .WithSetting("Acme:RateLimiting:NewOrderIdentifiers:PermitLimit", "101");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await OrderOfAsync(client, Names("a", 99));
        await client.StartHttpChallengeAsync("one.example.test", TestContext.Current.CancellationToken);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        string before = await StateAsync(harness);

        AcmeResponse refused = await OrderAsync(client, "one.example.test");
        string after = await StateAsync(harness);
        AcmeResponse placed = await OrderAsync(client, "two.example.test");

        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.Contains("FailedValidation", refused.Body, StringComparison.Ordinal);
        Assert.Null(refused.Location);
        Assert.Equal(before, after);
        Assert.Equal(HttpStatusCode.Created, placed.StatusCode);
    }

    [Fact]
    public async Task A_Challenge_POST_the_limit_refuses_leaves_the_Challenge_pending_and_queues_no_Validation()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:ChallengeAttempt:PermitLimit", "1");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await client.StartHttpChallengeAsync("one.example.test", TestContext.Current.CancellationToken);
        AcmeResponse order = await OrderAsync(client, "two.example.test");
        string authorizationUrl = RawJson.Strings(order.Body, "authorizations").Single();
        AcmeResponse authorization = await client.PostAsync(authorizationUrl, "", TestContext.Current.CancellationToken);
        AcmeChallenge challenge = AcmeTestClient.ChallengeOf(authorization.Body, "http-01");
        string before = await StateAsync(harness);

        AcmeResponse refused = await client.PostAsync(challenge.Url, "{}", TestContext.Current.CancellationToken);
        string after = await StateAsync(harness);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse polled = await client.PostAsync(challenge.Url, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.Equal(before, after);

        // Nothing was queued, so the cycle that performs Validations probed nothing for it.
        Assert.DoesNotContain(harness.OutboundHttpProbe.Requests, uri => uri.Host == "two.example.test");
        Assert.Equal("pending", RawJson.Text(polled.Body, "status"));
    }

    [Fact]
    public async Task A_keyChange_the_limit_refuses_writes_no_Account_Key_History_and_keeps_the_key()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:KeyChange:PermitLimit", "1");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        using var secondKey = AcmeSigningKey.Es256();
        using var thirdKey = AcmeSigningKey.Es256();
        await client.RollKeyAsync(secondKey, TestContext.Current.CancellationToken);
        using AcmeTestClient rolled = client.WithKey(harness, secondKey);
        string before = await StateAsync(harness);

        AcmeResponse refused = await rolled.RollKeyAsync(thirdKey, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.Equal(before, await StateAsync(harness));

        // The first key and the one rollover the window allowed; the refused one added none.
        Assert.Contains("key history 2", before, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_Order_of_more_than_a_hundred_Identifiers_is_malformed_writes_nothing_and_spends_no_permit()
    {
        using AcmeServerHarness harness = Harness()
            .WithSetting("Acme:RateLimiting:NewOrder:PermitLimit", "1")
            .WithSetting("Acme:RateLimiting:NewOrderIdentifiers:PermitLimit", "100");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        string before = await StateAsync(harness);

        AcmeResponse refused = await OrderOfAsync(client, Names("a", 101));
        string after = await StateAsync(harness);

        // One newOrder permit and the whole Identifier budget are left: a maximal Order fits.
        AcmeResponse maximal = await OrderOfAsync(client, Names("b", 100));

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal("application/problem+json", refused.ContentType);
        Assert.Equal(Malformed("An order may name at most 100 identifiers."), refused.Body);
        Assert.Equal(before, after);
        Assert.Equal(HttpStatusCode.Created, maximal.StatusCode);
    }

    [Fact]
    public async Task Entries_that_collapse_into_a_hundred_Identifiers_make_an_Order_that_spends_a_hundred_Identifier_permits()
    {
        // The maximum and the Identifier budget both count the Identifiers left after duplicates
        // are removed: 101 entries naming 100 fit a budget of 100, and leave none of it.
        using AcmeServerHarness harness = Harness()
            .WithSetting("Acme:RateLimiting:NewOrderIdentifiers:PermitLimit", "100");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse placed = await OrderOfAsync(client, [.. Names("a", 100), "A0.Example.Test"]);
        AcmeResponse overBudget = await OrderOfAsync(client, ["b0.example.test"]);

        Assert.Equal(HttpStatusCode.Created, placed.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, overBudget.StatusCode);
        Assert.Contains("Too many identifiers ordered from this address: the budget is 100 identifiers", overBudget.Body, StringComparison.Ordinal);
    }

    /// <summary>A JSON array nested <paramref name="depth"/> deep.</summary>
    private static string Nested(int depth) => new string('[', depth) + new string(']', depth);

    [Theory]
    [InlineData(65, false)]
    [InlineData(10_000, false)]
    [InlineData(65, true)]
    [InlineData(10_000, true)]
    public async Task A_JWS_nested_too_deep_leaves_its_nonce_unspent_and_counts_as_one_verification_failure(int depth, bool inTheProtectedHeader)
    {
        // A body that does not parse is a verification failure like any other and spends one
        // permit of that window (ADR 0049); it is refused before the nonce is looked at, so the
        // nonce is still good.
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:VerificationFailure:PermitLimit", "2");
        using AcmeTestClient client = new(harness);
        string nonce = await client.NewNonceAsync(TestContext.Current.CancellationToken);
        string before = await StateAsync(harness);

        AcmeResponse refused = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request =>
            {
                request.Nonce = nonce;

                if (inTheProtectedHeader)
                {
                    request.ProtectedHeaderJson = $$"""{"alg":"ES256","nonce":"{{nonce}}","url":"{{request.Url}}","x":{{Nested(depth)}},"jwk":{{request.JwkJson}}}""";
                }
                else
                {
                    request.RawBody = $$"""{"x":{{Nested(depth)}},{{request.BuildJson()[1..]}}""";
                }
            });
        string after = await StateAsync(harness);
        AcmeResponse retried = await RegisterWithAsync(client, nonce);
        AcmeResponse secondFailure = await PostGarbageAsync(harness);
        AcmeResponse thirdFailure = await PostGarbageAsync(harness);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            inTheProtectedHeader
                ? Malformed("The JWS protected header is not a JSON object.")
                : Malformed("The request body must be a flattened JWS JSON object with 'protected', 'payload' and 'signature'."),
            refused.Body);
        Assert.Equal(before, after);
        Assert.Equal(HttpStatusCode.Created, retried.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, secondFailure.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, thirdFailure.StatusCode);
    }

    public enum Repeated
    {
        Protected,
        Payload,
        Signature,
    }

    /// <summary>
    /// The three members of a flattened JWS, base64url as sent: the request itself, and another
    /// signed by the same key for newOrder's URL with a payload that asks only to look the key up.
    /// </summary>
    private sealed record Envelope(string Protected, string Payload, string Signature)
    {
        public static Envelope Of(string json)
        {
            JsonObject envelope = JsonNode.Parse(json)!.AsObject();

            return new Envelope(
                envelope["protected"]!.GetValue<string>(),
                envelope["payload"]!.GetValue<string>(),
                envelope["signature"]!.GetValue<string>());
        }

        public string Member(Repeated member) => member switch
        {
            Repeated.Protected => Protected,
            Repeated.Payload => Payload,
            _ => Signature,
        };
    }

    /// <summary>
    /// The request's flattened JWS with <paramref name="member"/> given twice: the request's own
    /// occurrence and the other JWS's, in the order asked, every other member the request's own.
    /// </summary>
    private static string WithRepeated(Envelope own, Envelope other, Repeated member, bool ownIsLast)
    {
        string Members(Repeated name) => name != member
            ? $"\"{Name(name)}\":\"{own.Member(name)}\""
            : ownIsLast
                ? $"\"{Name(name)}\":\"{other.Member(name)}\",\"{Name(name)}\":\"{own.Member(name)}\""
                : $"\"{Name(name)}\":\"{own.Member(name)}\",\"{Name(name)}\":\"{other.Member(name)}\"";

        return "{" + string.Join(",", Enum.GetValues<Repeated>().Select(Members)) + "}";
    }

    private static string Name(Repeated member) => member switch
    {
        Repeated.Protected => "protected",
        Repeated.Payload => "payload",
        _ => "signature",
    };

    private static async Task<AcmeResponse> PostWithRepeatedAsync(AcmeTestClient client, string nonce, Repeated member, bool ownIsLast)
    {
        var other = Envelope.Of(new JwsRequestBuilder(client.Key)
        {
            Url = AcmeTestClient.NewOrderUrl,
            Nonce = nonce,
            JwkJson = client.Key.Jwk,
            Payload = """{"onlyReturnExisting":true}""",
        }.BuildJson());

        return await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request =>
            {
                request.Nonce = nonce;
                request.RawBody = WithRepeated(Envelope.Of(request.BuildJson()), other, member, ownIsLast);
            });
    }

    [Theory]
    [InlineData(Repeated.Protected)]
    [InlineData(Repeated.Payload)]
    [InlineData(Repeated.Signature)]
    public async Task A_JWS_member_given_twice_is_read_as_its_last_occurrence(Repeated member)
    {
        // RFC 7515 §4 lets a recipient reject duplicate members or use the lexically last; the
        // ACME Server uses the last, for the JWS object as for its header. An earlier occurrence,
        // here one that would have made the request fail, is never read.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        string nonce = await client.NewNonceAsync(TestContext.Current.CancellationToken);

        AcmeResponse response = await PostWithRepeatedAsync(client, nonce, member, ownIsLast: true);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
    }

    [Theory]
    [InlineData(Repeated.Protected)]
    [InlineData(Repeated.Payload)]
    [InlineData(Repeated.Signature)]
    public async Task A_JWS_whose_last_occurrence_of_a_member_was_swapped_is_verified_over_it_and_refused_with_its_nonce_unspent(Repeated member)
    {
        // The signature is checked over exactly the protected header and payload that are read,
        // and with exactly the signature that is read: the request's own earlier occurrence, which
        // would verify, does not rescue it.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        string nonce = await client.NewNonceAsync(TestContext.Current.CancellationToken);
        string before = await StateAsync(harness);

        AcmeResponse refused = await PostWithRepeatedAsync(client, nonce, member, ownIsLast: false);
        string after = await StateAsync(harness);
        AcmeResponse retried = await RegisterWithAsync(client, nonce);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(Malformed("JWS verification error"), refused.Body);
        Assert.Equal(before, after);
        Assert.Equal(HttpStatusCode.Created, retried.StatusCode);
    }
}
