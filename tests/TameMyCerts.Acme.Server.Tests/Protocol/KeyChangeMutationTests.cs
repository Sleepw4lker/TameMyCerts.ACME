using System.Buffers.Text;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Server.Tests.Protocol;

/// <summary>
/// Seeded mutations of a key rollover (RFC 8555 §7.3.5) layer by layer, around the keyChange
/// object that <see cref="PayloadMutationTests"/> mutates: the inner protected header and its
/// base64url text, the new key in its <c>jwk</c>, the <c>oldKey</c> JWK, the inner JWS object the
/// outer one carries, and the outer protected header. Each mutated layer is signed again by the key
/// that signs it, the new key the inner JWS and the Account key the outer one, so it gets past the
/// signature into the code that reads it. Whatever the rollover has become, the answer is never a
/// server error and carries a fresh nonce; the Account key changes only when both JWS, the inner
/// <c>url</c>, <c>account</c> and <c>oldKey</c> are exactly what an honest client signs, and then
/// only to the key that signed the inner JWS; and a refusal changes no key, writes no Account Key
/// History row and no Audit Event.
/// </summary>
public sealed class KeyChangeMutationTests
{
    private static readonly string[] s_envelopeMembers = ["protected", "payload", "signature"];

    private static readonly string[] s_ecCoordinates = ["x", "y"];

    public enum Layer
    {
        /// <summary>The inner protected header as JSON, its <c>jwk</c> member by member included, signed again by the new key.</summary>
        InnerHeader,

        /// <summary>The base64url text of the inner protected header, signed again by the new key as it is.</summary>
        InnerProtected,

        /// <summary>The new key's JWK in the inner header, as bytes and coordinate by coordinate, signed again by the new key.</summary>
        InnerJwk,

        /// <summary>The <c>oldKey</c> JWK in the keyChange object, as bytes and coordinate by coordinate, signed again by the new key.</summary>
        OldKey,

        /// <summary>The inner JWS object, the outer payload, signed again by the Account key.</summary>
        InnerJws,

        /// <summary>The outer protected header, signed again by the Account key.</summary>
        OuterHeader,
    }

    /// <summary>Every layer with its seed and the fewest mutations its run checks.</summary>
    public static TheoryData<Layer, int, int> Layers => new()
    {
        { Layer.InnerHeader, 9171, 240 },
        { Layer.InnerProtected, 9172, 6 },
        { Layer.InnerJwk, 9173, 44 },
        { Layer.OldKey, 9174, 44 },
        { Layer.InnerJws, 9175, 136 },
        { Layer.OuterHeader, 9176, 68 },
    };

    [Theory]
    [MemberData(nameof(Layers))]
    public async Task A_mutated_key_rollover_is_answered_without_a_server_error_and_changes_the_key_only_when_it_is_the_honest_rollover(Layer layer, int seed, int minimum)
    {
        (int accepted, int refused) = await JudgeAsync(layer, sample => MutationsOf(layer, sample, seed), minimum);

        // Every layer has mutations the ACME Server refuses, and the layers with members a reader
        // may ignore, or repeat with their own value, have mutations it accepts: the run reached
        // the rollover itself, not only the refusals before it.
        Assert.True(refused >= 1, $"No mutation of the {layer} was refused.");
        Assert.True(accepted >= MinimumAccepted(layer), $"Only {accepted} mutations of the {layer} were accepted.");
    }

    /// <summary>
    /// Sends each mutation of the layer's honest sample (as <see cref="Probes"/> takes it from the
    /// rollover) as a rollover, judged as the seeded run judges it, fails on any finding or on fewer
    /// than <paramref name="minimum"/> mutations checked, and counts the rollovers accepted and
    /// refused. What <see cref="Mutations.MutationRegressions"/> replays a reported rollover through.
    /// </summary>
    internal static async Task<(int Accepted, int Refused)> JudgeAsync(Layer layer, Func<string, IEnumerable<Mutation>> mutationsOf, int minimum)
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer"))
            .WithSetting("Acme:RateLimiting:Enabled", "false");
        using Rollover rollover = new(harness);
        await rollover.Client.RegisterAsync(cancellationToken);
        string state = await DatabaseState.OfAsync(harness, cancellationToken);
        MutationFindings findings = new();
        int accepted = 0;
        int refused = 0;

        foreach (Probe probe in Probes(layer, rollover.Honest("a-nonce-of-the-length-a-nonce-has-00000000"), mutationsOf))
        {
            Request request = rollover.Honest(await rollover.Client.NewNonceAsync(cancellationToken));
            Sent sent = probe.Build(request, probe.Mutation.Apply(probe.Sample(request)));
            int auditEvents = harness.AuditSink.Written.Count;
            int rolledOver = harness.AuditSink.Of(AuditEvents.AccountKeyRolledOver).Count;
            AcmeResponse response = await PostAsync(rollover.Client, sent.Body, cancellationToken);

            await findings.CheckAsync(probe.Mutation, sent.Body, async () =>
            {
                string before = state;
                state = await DatabaseState.OfAsync(harness, cancellationToken);

                if ((int)response.StatusCode >= 500)
                {
                    return $"answered {(int)response.StatusCode}: {response.Body}";
                }

                if (response.ReplayNonce is null)
                {
                    return $"answered {(int)response.StatusCode} without a Replay-Nonce: {response.Body}";
                }

                if (!response.Response.IsSuccessStatusCode)
                {
                    refused++;

                    return state != before || harness.AuditSink.Written.Count != auditEvents
                        ? $"refused the rollover with {response.Body} and still changed state or wrote an Audit Event"
                        : null;
                }

                accepted++;
                string? violation = NotTheHonestRollover(sent, request)
                    ?? RolledOverToTheNewKey(response, request, before, state, harness.AuditSink.Of(AuditEvents.AccountKeyRolledOver).Count - rolledOver);

                // The Account has the new key now, whatever the check found: the client signs with
                // it from here on, and the next rollover needs another.
                rollover.Rolled(harness);
                state = await DatabaseState.OfAsync(harness, cancellationToken);

                return violation is null ? null : $"accepted the rollover with {response.Body}, but {violation}";
            });
        }

        findings.AssertNone(minimum);

        return (accepted, refused);
    }

    private static int MinimumAccepted(Layer layer) => layer switch
    {
        Layer.InnerHeader or Layer.InnerJws or Layer.OuterHeader => 1,
        _ => 0,
    };

    /// <summary>The seeded mutations of one layer, made from the layer's honest sample as text.</summary>
    private static IEnumerable<Mutation> MutationsOf(Layer layer, string sample, int seed)
    {
        IEnumerable<Mutation> Json() => Mutator.JsonMembers(sample)
            .Concat(Mutator.JsonMembers(sample, adding: true))
            .Concat(Mutator.Bytes(Encoding.UTF8.GetBytes(sample), seed, 24));

        return layer switch
        {
            Layer.InnerHeader => Json(),
            Layer.InnerProtected => Mutator.Base64UrlReencodings(sample),
            Layer.InnerJwk or Layer.OldKey => JwkMutations(sample, seed),
            Layer.InnerJws => Json().Concat(s_envelopeMembers.SelectMany(member =>
                Mutator.Base64UrlReencodings(JsonNode.Parse(sample)![member]!.GetValue<string>()).Select(inner => InMember(inner, member, decoded: false)))),
            _ => Mutator.JsonMembers(sample)
                .Concat(Mutator.Bytes(Encoding.UTF8.GetBytes(sample), seed, 16)),
        };
    }

    /// <summary>Every mutation of one layer, with how the layer is taken from an honest request and how its mutated bytes become the body.</summary>
    private static IEnumerable<Probe> Probes(Layer layer, Request honest, Func<string, IEnumerable<Mutation>> mutationsOf)
    {
        static Mutation In(string where, Mutation mutation) => mutation with { Kind = where + ": " + mutation.Kind };

        return layer switch
        {
            Layer.InnerHeader => mutationsOf(honest.InnerHeader)
                .Select(mutation => new Probe(
                    In("inner protected header", mutation),
                    request => Encoding.UTF8.GetBytes(request.InnerHeader),
                    (request, mutated) => request.WithInner(Base64Url.EncodeToString(mutated), request.InnerPayloadPart))),
            Layer.InnerProtected => mutationsOf(honest.InnerProtectedPart)
                .Select(mutation => new Probe(
                    In("inner 'protected'", mutation),
                    request => Encoding.ASCII.GetBytes(request.InnerProtectedPart),
                    (request, mutated) => request.WithInner(Encoding.ASCII.GetString(mutated), request.InnerPayloadPart))),
            Layer.InnerJwk => mutationsOf(honest.NewKey.Jwk)
                .Select(mutation => new Probe(
                    In("inner 'jwk'", mutation),
                    request => Encoding.UTF8.GetBytes(request.NewKey.Jwk),
                    (request, mutated) => request.WithInner(Base64Url.EncodeToString(request.InnerHeaderWithJwk(mutated)), request.InnerPayloadPart))),
            Layer.OldKey => mutationsOf(honest.Client.Key.Jwk)
                .Select(mutation => new Probe(
                    In("keyChange 'oldKey'", mutation),
                    request => Encoding.UTF8.GetBytes(request.Client.Key.Jwk),
                    (request, mutated) => request.WithInner(request.InnerProtectedPart, Base64Url.EncodeToString(request.InnerPayloadWithOldKey(mutated))))),
            Layer.InnerJws => mutationsOf(honest.InnerJws.Json)
                .Select(mutation => new Probe(
                    In("inner JWS object", mutation),
                    request => Encoding.UTF8.GetBytes(request.InnerJws.Json),
                    (request, mutated) => request.InnerJws with { Body = request.Outer(request.OuterProtectedPart, Base64Url.EncodeToString(mutated)) })),
            _ => mutationsOf(honest.OuterHeader)
                .Select(mutation => new Probe(
                    In("outer protected header", mutation),
                    request => Encoding.UTF8.GetBytes(request.OuterHeader),
                    (request, mutated) => request.InnerJws with { Body = request.Outer(Base64Url.EncodeToString(mutated), Base64Url.EncodeToString(Encoding.UTF8.GetBytes(request.InnerJws.Json))) })),
        };
    }

    /// <summary>
    /// A JWK changed as bytes, and each coordinate re-encoded the ways RFC 7515 §2 rules out or
    /// changed in the bytes it decodes to. Its members one by one are what
    /// <see cref="Mutator.JsonMembers"/> changes, in the inner header here and in the keyChange
    /// object in <see cref="PayloadMutationTests"/>.
    /// </summary>
    private static IEnumerable<Mutation> JwkMutations(string jwk, int seed)
    {
        IEnumerable<Mutation> mutations = Mutator.Bytes(Encoding.UTF8.GetBytes(jwk), seed, 16);

        foreach (string member in s_ecCoordinates)
        {
            string encoded = JsonNode.Parse(jwk)![member]!.GetValue<string>();

            mutations = mutations
                .Concat(Mutator.Base64UrlReencodings(encoded).Select(inner => InMember(inner, member, decoded: false)))
                .Concat(Mutator.Bytes(Base64Url.DecodeFromChars(encoded), seed + member[0], 8).Select(inner => InMember(inner, member, decoded: true)));
        }

        return mutations;
    }

    /// <summary>A mutation of one string member's value, the text or the bytes it decodes to, with the rest of the JSON left as it is.</summary>
    internal static Mutation InMember(Mutation inner, string member, bool decoded) =>
        new(inner.Seed, inner.Iteration, $"'{member}' {(decoded ? "decoded" : "encoded")}: {inner.Kind}", bytes =>
        {
            JsonObject json = JsonNode.Parse(bytes)!.AsObject();
            string encoded = json[member]!.GetValue<string>();
            json[member] = decoded
                ? Base64Url.EncodeToString(inner.Apply(Base64Url.DecodeFromChars(encoded)))
                : Encoding.ASCII.GetString(inner.Apply(Encoding.ASCII.GetBytes(encoded)));

            return Encoding.UTF8.GetBytes(json.ToJsonString());
        });

    private static async Task<AcmeResponse> PostAsync(AcmeTestClient client, byte[] body, CancellationToken cancellationToken)
    {
        using ByteArrayContent content = new(body);
        content.Headers.ContentType = MediaTypeHeaderValue.Parse(JwsRequestBuilder.JoseContentType);
        HttpResponseMessage response = await client.Http.PostAsync(AcmeTestClient.KeyChangeUrl, content, cancellationToken);

        return new AcmeResponse(response, await response.Content.ReadAsStringAsync(cancellationToken));
    }

    /// <summary>
    /// What makes the body other than the rollover an honest client signs, read the way RFC 8259
    /// and RFC 7515 allow (a repeated member counts by its lexically last value, a member nobody
    /// reads is ignored), or null when it is that rollover: the outer JWS signed by the Account for
    /// the keyChange URL and the nonce it was given, carrying the inner JWS exactly as the new key
    /// signed it, every part base64url as RFC 7515 §2 writes it, whose header names the keyChange
    /// URL and the new key and whose keyChange object names the Account and the key it has.
    /// </summary>
    private static string? NotTheHonestRollover(Sent sent, Request request)
    {
        if (Members(sent.Body) is not { } outer || outer.ContainsKey("header"))
        {
            return "the outer JWS is no flattened JWS object";
        }

        if (Base64UrlMember(outer, "protected") is not { } outerHeaderBytes || Members(outerHeaderBytes) is not { } outerHeader)
        {
            return "the outer 'protected' is no base64url JSON object";
        }

        if (Text(outerHeader, "alg") != request.Client.Key.Algorithm
            || Text(outerHeader, "nonce") != request.Nonce
            || Text(outerHeader, "url") != AcmeTestClient.KeyChangeUrl
            || Text(outerHeader, "kid") != request.Client.AccountUrl
            || outerHeader.ContainsKey("jwk"))
        {
            return "the outer protected header is not the Account's for the keyChange URL";
        }

        if (Base64UrlMember(outer, "payload") is not { } innerBytes || Members(innerBytes) is not { } inner || inner.ContainsKey("header"))
        {
            return "the outer 'payload' is no base64url flattened JWS object";
        }

        if (Text(inner, "protected") != sent.InnerProtectedPart
            || Text(inner, "payload") != sent.InnerPayloadPart
            || Text(inner, "signature") != sent.InnerSignature
            || !IsBase64Url(sent.InnerProtectedPart)
            || !IsBase64Url(sent.InnerPayloadPart))
        {
            return "the inner JWS is not the one the new key signed, in base64url";
        }

        if (Members(Base64Url.DecodeFromChars(sent.InnerProtectedPart)) is not { } innerHeader
            || Text(innerHeader, "alg") != request.NewKey.Algorithm
            || Text(innerHeader, "url") != AcmeTestClient.KeyChangeUrl
            || innerHeader.ContainsKey("kid")
            || !innerHeader.TryGetValue("jwk", out JsonElement jwk)
            || !JwkByValue.NamesTheKey(jwk, request.NewKey.Jwk))
        {
            return "the inner protected header does not name the keyChange URL and the new key";
        }

        if (Members(Base64Url.DecodeFromChars(sent.InnerPayloadPart)) is not { } change
            || Text(change, "account") != request.Client.AccountUrl
            || !change.TryGetValue("oldKey", out JsonElement oldKey)
            || !JwkByValue.NamesTheKey(oldKey, request.Client.Key.Jwk))
        {
            return "the keyChange object does not name the Account and the key it has";
        }

        return null;
    }

    /// <summary>What is wrong with what an accepted rollover did, or null when the Account took the new key, once, with its history row and Audit Event.</summary>
    private static string? RolledOverToTheNewKey(AcmeResponse response, Request request, string before, string after, int rolledOverEvents)
    {
        string[] added = [.. after.Split('\n').Except(before.Split('\n'), StringComparer.Ordinal)];
        string[] accounts = [.. after.Split('\n').Where(line => line.StartsWith("account ", StringComparison.Ordinal))];

        return response.StatusCode is HttpStatusCode.OK
            && accounts.Length is 1
            && accounts[0].Contains($" {request.NewKey.Thumbprint} ", StringComparison.Ordinal)
            && added.Count(line => line.StartsWith("key history ", StringComparison.Ordinal)) is 1
            && rolledOverEvents is 1
            ? null
            : $"the Account did not take the new key once: {string.Join("; ", added)}, {rolledOverEvents} rollover Audit Events";
    }

    /// <summary>
    /// A JSON object's members by their lexically last values, or null when the bytes are no JSON
    /// object. Bytes that are no UTF-8 read as U+FFFD, as a reader that takes only the members it
    /// knows may read them (RFC 8259 §9).
    /// </summary>
    private static Dictionary<string, JsonElement>? Members(byte[] json)
    {
        try
        {
            using var document = JsonDocument.Parse(Encoding.UTF8.GetString(json));

            if (document.RootElement.ValueKind is not JsonValueKind.Object)
            {
                return null;
            }

            Dictionary<string, JsonElement> members = new(StringComparer.Ordinal);

            foreach (JsonProperty member in document.RootElement.EnumerateObject())
            {
                members[member.Name] = member.Value.Clone();
            }

            return members;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>The member's text, or null when it is absent, no string, or a string no .NET string can hold.</summary>
    private static string? Text(Dictionary<string, JsonElement> members, string name)
    {
        if (!members.TryGetValue(name, out JsonElement value) || value.ValueKind is not JsonValueKind.String)
        {
            return null;
        }

        try
        {
            return value.GetString();
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    /// <summary>The bytes a member's base64url text decodes to, or null when it is no base64url as RFC 7515 §2 writes it.</summary>
    private static byte[]? Base64UrlMember(Dictionary<string, JsonElement> members, string name) =>
        Text(members, name) is { } text && IsBase64Url(text) ? Base64Url.DecodeFromChars(text) : null;

    /// <summary>Base64url as RFC 7515 §2 writes it: the URL-safe alphabet only, no padding, no white space.</summary>
    private static bool IsBase64Url(string text) =>
        text.Length % 4 is not 1 && text.All(character => char.IsAsciiLetterOrDigit(character) || character is '-' or '_');

    /// <summary>One mutation: how the layer it changes is taken from the honest request, and how the changed layer becomes what is sent.</summary>
    private sealed record Probe(Mutation Mutation, Func<Request, byte[]> Sample, Func<Request, byte[], Sent> Build);

    /// <summary>The body sent, with the inner JWS parts the new key signed for it.</summary>
    private sealed record Sent(byte[] Body, string Json, string InnerProtectedPart, string InnerPayloadPart, string InnerSignature);

    /// <summary>The Account rolling its key over, and the key it rolls over to next.</summary>
    private sealed class Rollover(AcmeServerHarness harness) : IDisposable
    {
        public AcmeTestClient Client { get; private set; } = new(harness);

        public AcmeSigningKey NewKey { get; private set; } = AcmeSigningKey.Es256();

        /// <summary>The rollover an honest client sends now, with the nonce it spends.</summary>
        public Request Honest(string nonce) => new(Client, NewKey, nonce);

        /// <summary>The Account took the new key: the client signs with it from now on, and the next rollover is to a fresh one.</summary>
        public void Rolled(AcmeServerHarness server)
        {
            AcmeTestClient rolled = Client.WithKey(server, NewKey);
            Client.Dispose();
            Client = rolled;
            NewKey = AcmeSigningKey.Es256();
        }

        public void Dispose()
        {
            NewKey.Dispose();
            Client.Dispose();
        }
    }

    /// <summary>The key rollover an honest client sends: the inner JWS the new key signs, in the outer JWS the Account key signs.</summary>
    private sealed class Request(AcmeTestClient client, AcmeSigningKey newKey, string nonce)
    {
        private Sent? _innerJws;

        public AcmeTestClient Client => client;

        public AcmeSigningKey NewKey => newKey;

        public string Nonce => nonce;

        public string InnerHeader => $$"""{"alg":"{{newKey.Algorithm}}","url":"{{AcmeTestClient.KeyChangeUrl}}","jwk":{{newKey.Jwk}}}""";

        public string InnerPayload => $$"""{"account":"{{client.AccountUrl}}","oldKey":{{client.Key.Jwk}}}""";

        public string OuterHeader => $$"""{"alg":"{{client.Key.Algorithm}}","nonce":"{{nonce}}","url":"{{AcmeTestClient.KeyChangeUrl}}","kid":"{{client.AccountUrl}}"}""";

        public string InnerProtectedPart => Base64Url.EncodeToString(Encoding.UTF8.GetBytes(InnerHeader));

        public string InnerPayloadPart => Base64Url.EncodeToString(Encoding.UTF8.GetBytes(InnerPayload));

        public string OuterProtectedPart => Base64Url.EncodeToString(Encoding.UTF8.GetBytes(OuterHeader));

        /// <summary>The honest inner JWS and the rollover that carries it, signed once: an ECDSA signature differs every time it is made.</summary>
        public Sent InnerJws => _innerJws ??= WithInner(InnerProtectedPart, InnerPayloadPart);

        /// <summary>The inner header with the JWK bytes as they are in place of the new key's.</summary>
        public byte[] InnerHeaderWithJwk(byte[] jwk) =>
        [
            .. Encoding.UTF8.GetBytes($$"""{"alg":"{{newKey.Algorithm}}","url":"{{AcmeTestClient.KeyChangeUrl}}","jwk":"""),
            .. jwk,
            .. "}"u8,
        ];

        /// <summary>The keyChange object with the JWK bytes as they are in place of the Account's key.</summary>
        public byte[] InnerPayloadWithOldKey(byte[] jwk) =>
        [
            .. Encoding.UTF8.GetBytes($$"""{"account":"{{client.AccountUrl}}","oldKey":"""),
            .. jwk,
            .. "}"u8,
        ];

        /// <summary>The inner JWS of the two parts as given, signed over them as given by the new key, in the honest outer JWS.</summary>
        public Sent WithInner(string protectedPart, string payloadPart)
        {
            string signature = Base64Url.EncodeToString(newKey.Sign(Encoding.ASCII.GetBytes(protectedPart + "." + payloadPart)));
            string json = new JsonObject
            {
                ["protected"] = protectedPart,
                ["payload"] = payloadPart,
                ["signature"] = signature,
            }.ToJsonString();

            return new Sent(Outer(OuterProtectedPart, Base64Url.EncodeToString(Encoding.UTF8.GetBytes(json))), json, protectedPart, payloadPart, signature);
        }

        /// <summary>The outer flattened JWS of the two parts as given, signed over them as given by the Account key.</summary>
        public byte[] Outer(string protectedPart, string payloadPart)
        {
            string signature = Base64Url.EncodeToString(client.Key.Sign(Encoding.ASCII.GetBytes(protectedPart + "." + payloadPart)));

            return Encoding.UTF8.GetBytes(new JsonObject
            {
                ["protected"] = protectedPart,
                ["payload"] = payloadPart,
                ["signature"] = signature,
            }.ToJsonString());
        }
    }
}
