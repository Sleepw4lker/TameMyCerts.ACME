using System.Buffers.Text;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using TameMyCerts.Acme.Domain.Tests.Accounts;
using TameMyCerts.Acme.Server.Tests.Endpoints;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Server.Tests.Protocol;

/// <summary>
/// Seeded mutations of a signed finalize request (RFC 8555 §6.2, §7.4): of the flattened JWS as
/// sent, and of its protected header and payload signed again by the Account key, which is what
/// gets a mutation past the signature. Whatever arrives, the answer is never a server error, and a
/// request that is not exactly what the client signed — every part base64url as RFC 7515 §2 writes
/// it, the header naming the nonce, URL and Account it was signed for, the payload the CSR — changes
/// no state and never reaches the Certification Authority.
/// </summary>
public sealed class JwsMutationTests
{
    private const string DnsName = "www.example.test";

    private static readonly string[] s_envelopeMembers = ["protected", "payload", "signature"];

    [Fact]
    public async Task A_mutated_signed_request_is_answered_without_a_server_error_and_changes_nothing_unless_it_is_the_signed_request()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer").ForRsa())
            .WithSetting("Acme:RateLimiting:Enabled", "false");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(cancellationToken);

        // A key that is the same on every run and signs deterministically, so the payload is too.
        using var key = RSA.Create(WeakRsaKeys.FermatResistantNeighbours());
        string payload = CertificateSigningRequests.Payload(CertificateSigningRequests.WithoutSubject(key, DnsName));
        string finalizeUrl = await ReadyAsync(harness, client, cancellationToken);
        string state = await DatabaseState.OfAsync(harness, cancellationToken);
        MutationFindings findings = new();
        int accepted = 0;

        foreach (Probe probe in Probes(new Request(client, "a-nonce-of-the-length-a-nonce-has-00000000", finalizeUrl, payload)))
        {
            int submissions = harness.CertificationAuthorityClient.Submissions.Count;
            Request request = new(client, await client.NewNonceAsync(cancellationToken), finalizeUrl, payload);
            (byte[] body, string signature) = probe.Body(request, probe.Mutation.Apply(probe.Sample(request)));
            using ByteArrayContent content = new(body);
            content.Headers.ContentType = MediaTypeHeaderValue.Parse(JwsRequestBuilder.JoseContentType);
            using HttpResponseMessage response = await client.Http.PostAsync(finalizeUrl, content, cancellationToken);
            string answer = await response.Content.ReadAsStringAsync(cancellationToken);

            await findings.CheckAsync(probe.Mutation, body, async () =>
            {
                if ((int)response.StatusCode >= 500)
                {
                    return $"answered {(int)response.StatusCode}: {answer}";
                }

                if (response.IsSuccessStatusCode)
                {
                    accepted++;
                    finalizeUrl = await ReadyAsync(harness, client, cancellationToken);
                    state = await DatabaseState.OfAsync(harness, cancellationToken);

                    return IsTheSignedRequest(body, request, signature) ? null : $"accepted a request that is not exactly the one signed: {answer}";
                }

                if (harness.CertificationAuthorityClient.Submissions.Count != submissions)
                {
                    return $"refused the request with {answer} after submitting it to the Certification Authority";
                }

                string before = state;
                state = await DatabaseState.OfAsync(harness, cancellationToken);

                return state == before ? null : $"refused the request with {answer} and changed state";
            });
        }

        findings.AssertNone(minimum: 190);

        // Mutations that leave the signed request as it was, a member repeated with its own value
        // say, show that the run reached finalization and not only the refusals before it.
        Assert.InRange(accepted, 5, MutationRun.Current.Scaled(30));
    }

    private static async Task<string> ReadyAsync(AcmeServerHarness harness, AcmeTestClient client, CancellationToken cancellationToken)
    {
        AcmeResponse order = await client.MakeReadyAsync(harness, cancellationToken, ("dns", DnsName));

        return RawJson.Text(order.Body, "finalize");
    }

    /// <summary>Every mutation, with the layer of the request it changes and how that layer becomes the body.</summary>
    private static IEnumerable<Probe> Probes(Request honest)
    {
        static (byte[], string) AsSent(Request request, byte[] mutated) => (mutated, request.Signed.Signature);

        static (byte[], string) HeaderSigned(Request request, byte[] mutated) =>
            request.Envelope(Base64Url.EncodeToString(mutated), request.PayloadPart);

        static (byte[], string) ProtectedSigned(Request request, byte[] mutated) =>
            request.Envelope(Encoding.ASCII.GetString(mutated), request.PayloadPart);

        static (byte[], string) PayloadSigned(Request request, byte[] mutated) =>
            request.Envelope(request.ProtectedPart, Base64Url.EncodeToString(mutated));

        static (byte[], string) PayloadPartSigned(Request request, byte[] mutated) =>
            request.Envelope(request.ProtectedPart, Encoding.ASCII.GetString(mutated));

        static byte[] Body(Request request) => request.Signed.Body;

        static Mutation In(string layer, Mutation mutation) => mutation with { Kind = layer + ": " + mutation.Kind };

        IEnumerable<Probe> envelope = Mutator.Bytes(Body(honest), 9122, 60)
            .Concat(Mutator.JsonMembers(Encoding.UTF8.GetString(Body(honest))))
            .Concat(s_envelopeMembers.SelectMany(member =>
                Mutator.Base64UrlReencodings(JsonNode.Parse(Body(honest))![member]!.GetValue<string>()).Select(inner => InMember(inner, member))))
            .Select(mutation => new Probe(In("body as sent", mutation), Body, AsSent));

        IEnumerable<Probe> header = Mutator.JsonMembers(honest.Header)
            .Concat(Mutator.Bytes(Encoding.UTF8.GetBytes(honest.Header), 9130, 30))
            .Select(mutation => new Probe(In("protected header signed", mutation), request => Encoding.UTF8.GetBytes(request.Header), HeaderSigned))
            .Concat(Mutator.Base64UrlReencodings(honest.ProtectedPart)
                .Select(mutation => new Probe(In("'protected' signed", mutation), request => Encoding.ASCII.GetBytes(request.ProtectedPart), ProtectedSigned)));

        IEnumerable<Probe> payload = Mutator.JsonMembers(honest.Payload)
            .Concat(Mutator.Bytes(Encoding.UTF8.GetBytes(honest.Payload), 9123, 20))
            .Concat(Mutator.Base64UrlReencodings(JsonNode.Parse(honest.Payload)!["csr"]!.GetValue<string>()).Select(inner => InMember(inner, "csr")))
            .Select(mutation => new Probe(In("payload signed", mutation), request => Encoding.UTF8.GetBytes(request.Payload), PayloadSigned))
            .Concat(Mutator.Base64UrlReencodings(honest.PayloadPart)
                .Select(mutation => new Probe(In("'payload' signed", mutation), request => Encoding.ASCII.GetBytes(request.PayloadPart), PayloadPartSigned)));

        return envelope.Concat(header).Concat(payload);
    }

    /// <summary>A mutation of one string member's text, with the rest of the JSON left as it is.</summary>
    private static Mutation InMember(Mutation inner, string member) =>
        new(inner.Seed, inner.Iteration, $"'{member}': {inner.Kind}", bytes =>
        {
            JsonObject json = JsonNode.Parse(bytes)!.AsObject();
            json[member] = Encoding.ASCII.GetString(inner.Apply(Encoding.ASCII.GetBytes(json[member]!.GetValue<string>())));

            return Encoding.UTF8.GetBytes(json.ToJsonString());
        });

    /// <summary>
    /// Whether the body is exactly the request the client signed, read the way RFC 7515 allows: a
    /// repeated member counts by its lexically last value, and members nobody reads are ignored.
    /// </summary>
    private static bool IsTheSignedRequest(byte[] body, Request request, string signature)
    {
        try
        {
            using var envelope = JsonDocument.Parse(body);
            Dictionary<string, JsonElement> parts = LastValues(envelope.RootElement);

            if (parts.ContainsKey("header")
                || Text(parts, "signature") != signature
                || Text(parts, "protected") is not string protectedPart || !IsBase64Url(protectedPart)
                || Text(parts, "payload") is not string payloadPart || !IsBase64Url(payloadPart))
            {
                return false;
            }

            using var header = JsonDocument.Parse(Base64Url.DecodeFromChars(protectedPart));
            using var payload = JsonDocument.Parse(Base64Url.DecodeFromChars(payloadPart));
            Dictionary<string, JsonElement> members = LastValues(header.RootElement);

            return Text(members, "alg") == "ES256"
                && Text(members, "nonce") == request.Nonce
                && Text(members, "url") == request.FinalizeUrl
                && Text(members, "kid") == request.Client.AccountUrl
                && !members.ContainsKey("jwk")
                && !members.ContainsKey("crit")
                && Text(LastValues(payload.RootElement), "csr") == JsonNode.Parse(request.Payload)!["csr"]!.GetValue<string>();
        }
        catch (Exception exception) when (exception is JsonException or InvalidOperationException or FormatException)
        {
            return false;
        }
    }

    private static Dictionary<string, JsonElement> LastValues(JsonElement json)
    {
        Dictionary<string, JsonElement> values = new(StringComparer.Ordinal);

        foreach (JsonProperty member in json.EnumerateObject())
        {
            values[member.Name] = member.Value;
        }

        return values;
    }

    private static string? Text(Dictionary<string, JsonElement> members, string name) =>
        members.TryGetValue(name, out JsonElement value) && value.ValueKind is JsonValueKind.String ? value.GetString() : null;

    /// <summary>Base64url as RFC 7515 §2 writes it: the URL-safe alphabet only, no padding, no white space.</summary>
    private static bool IsBase64Url(string text) =>
        text.Length % 4 is not 1 && text.All(character => char.IsAsciiLetterOrDigit(character) || character is '-' or '_');

    /// <summary>One mutation: the layer of the request it changes, and how the changed layer becomes a body and the signature a client would have sent with it.</summary>
    private sealed record Probe(Mutation Mutation, Func<Request, byte[]> Sample, Func<Request, byte[], (byte[] Body, string Signature)> Body);

    /// <summary>The finalize request an honest client sends, with the nonce it spends.</summary>
    private sealed class Request(AcmeTestClient client, string nonce, string finalizeUrl, string payload)
    {
        private (byte[] Body, string Signature)? _signed;

        public AcmeTestClient Client => client;

        public string Nonce => nonce;

        public string FinalizeUrl => finalizeUrl;

        public string Payload => payload;

        /// <summary>The request as the client signs and sends it, signed once: an ECDSA signature differs every time it is made.</summary>
        public (byte[] Body, string Signature) Signed => _signed ??= Envelope(ProtectedPart, PayloadPart);

        public string Header => $$"""{"alg":"ES256","nonce":"{{Nonce}}","url":"{{FinalizeUrl}}","kid":"{{Client.AccountUrl}}"}""";

        public string ProtectedPart => Base64Url.EncodeToString(Encoding.UTF8.GetBytes(Header));

        public string PayloadPart => Base64Url.EncodeToString(Encoding.UTF8.GetBytes(Payload));

        /// <summary>The flattened JWS of the two parts as given, signed over them as given.</summary>
        public (byte[] Body, string Signature) Envelope(string protectedPart, string payloadPart)
        {
            string signature = Base64Url.EncodeToString(Client.Key.Sign(Encoding.ASCII.GetBytes(protectedPart + "." + payloadPart)));
            JsonObject envelope = new()
            {
                ["protected"] = protectedPart,
                ["payload"] = payloadPart,
                ["signature"] = signature,
            };

            return (Encoding.UTF8.GetBytes(envelope.ToJsonString()), signature);
        }
    }
}
