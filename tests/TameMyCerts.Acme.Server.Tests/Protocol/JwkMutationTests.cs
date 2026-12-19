using System.Buffers.Text;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Server.Tests.Protocol;

/// <summary>
/// Seeded mutations of the JWK a newAccount request embeds (RFC 8555 §7.3), each signed by the
/// client's real key. Whatever the JWK has become, the answer is never a server error, and an
/// Account is only ever registered for the key that signed: a mutated JWK that is another key, or
/// no key, registers nothing.
/// </summary>
public sealed class JwkMutationTests
{
    private const string Payload = """{"termsOfServiceAgreed":true}""";

    public static TheoryData<string, int> Algorithms => new()
    {
        { "ES256", 9124 },
        { "RS256", 9125 },
        { "ML-DSA-65", 9126 },
    };

    [Theory]
    [MemberData(nameof(Algorithms))]
    public async Task A_mutated_JWK_never_causes_a_server_error_and_registers_only_the_key_that_signed(string algorithm, int seed)
    {
        Assert.SkipWhen(algorithm.StartsWith("ML-DSA", StringComparison.Ordinal) && !MLDsa.IsSupported, "This host's CNG has no post-quantum support.");
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer"))
            .WithSetting("Acme:RateLimiting:Enabled", "false");
        using AcmeTestClient client = new(harness, AcmeSigningKey.For(algorithm));
        byte[] sample = Encoding.UTF8.GetBytes(client.Key.Jwk);
        string state = await DatabaseState.OfAsync(harness, cancellationToken);
        MutationFindings findings = new();
        int accepted = 0;

        foreach (Mutation mutation in MutationsOf(client.Key.Jwk, seed))
        {
            byte[] jwk = mutation.Apply(sample);

            byte[] body = Signed(client, await client.NewNonceAsync(cancellationToken), jwk);
            using ByteArrayContent content = new(body);
            content.Headers.ContentType = MediaTypeHeaderValue.Parse(JwsRequestBuilder.JoseContentType);
            using HttpResponseMessage response = await client.Http.PostAsync(AcmeTestClient.NewAccountUrl, content, cancellationToken);
            string answer = await response.Content.ReadAsStringAsync(cancellationToken);

            await findings.CheckAsync(mutation, jwk, async () =>
            {
                if ((int)response.StatusCode >= 500)
                {
                    return $"answered {(int)response.StatusCode}: {answer}";
                }

                string before = state;
                state = await DatabaseState.OfAsync(harness, cancellationToken);

                if (!response.IsSuccessStatusCode)
                {
                    return state == before ? null : $"refused the request with {answer} and changed state";
                }

                accepted++;
                string[] accounts = [.. state.Split('\n').Where(row => row.StartsWith("account ", StringComparison.Ordinal))];

                return accounts.Length is 1 && accounts[0].Contains($" {client.Key.Thumbprint} ", StringComparison.Ordinal)
                    ? null
                    : $"registered an Account for a key that did not sign: {string.Join("; ", accounts)}";
            });
        }

        findings.AssertNone(minimum: 100);

        // A repeated JWK member, say, still names the key, so some mutations are
        // registrations: the run reached the Account, not only the refusals before it.
        Assert.InRange(accepted, 2, MutationRun.Current.Scaled(60));
    }

    private static IEnumerable<Mutation> MutationsOf(string jwk, int seed)
    {
        JsonObject members = JsonNode.Parse(jwk)!.AsObject();
        string[] values = [.. members.Where(member => member.Key is not ("kty" or "crv" or "alg")).Select(member => member.Key)];
        IEnumerable<Mutation> mutations = Mutator.JsonMembers(jwk).Concat(Mutator.Bytes(Encoding.UTF8.GetBytes(jwk), seed, 40));

        // The same number of mutations of the key material whether it is in two members (n and e,
        // x and y) or in one (an AKP key's pub).
        foreach (string member in values)
        {
            string encoded = members[member]!.GetValue<string>();

            mutations = mutations
                .Concat(Mutator.Base64UrlReencodings(encoded).Select(inner => InMember(inner, member, decoded: false)))
                .Concat(Mutator.Bytes(Base64Url.DecodeFromChars(encoded), seed + member[0], 24 / values.Length).Select(inner => InMember(inner, member, decoded: true)));
        }

        return mutations;
    }

    /// <summary>A mutation of one member's value, the encoded text or the bytes it decodes to, with the rest of the JWK left as it is.</summary>
    private static Mutation InMember(Mutation inner, string member, bool decoded) =>
        new(inner.Seed, inner.Iteration, $"'{member}' {(decoded ? "decoded" : "encoded")}: {inner.Kind}", bytes =>
        {
            JsonObject json = JsonNode.Parse(bytes)!.AsObject();
            string encoded = json[member]!.GetValue<string>();
            json[member] = decoded
                ? Base64Url.EncodeToString(inner.Apply(Base64Url.DecodeFromChars(encoded)))
                : Encoding.ASCII.GetString(inner.Apply(Encoding.ASCII.GetBytes(encoded)));

            return Encoding.UTF8.GetBytes(json.ToJsonString());
        });

    /// <summary>A newAccount request whose protected header carries the JWK bytes as they are, signed by the client's real key.</summary>
    private static byte[] Signed(AcmeTestClient client, string nonce, byte[] jwk)
    {
        byte[] header =
        [
            .. Encoding.UTF8.GetBytes($$"""{"alg":"{{client.Key.Algorithm}}","nonce":"{{nonce}}","url":"{{AcmeTestClient.NewAccountUrl}}","jwk":"""),
            .. jwk,
            .. "}"u8,
        ];
        string protectedPart = Base64Url.EncodeToString(header);
        string payloadPart = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(Payload));
        string signature = Base64Url.EncodeToString(client.Key.Sign(Encoding.ASCII.GetBytes(protectedPart + "." + payloadPart)));

        return Encoding.UTF8.GetBytes($$"""{"protected":"{{protectedPart}}","payload":"{{payloadPart}}","signature":"{{signature}}"}""");
    }
}
