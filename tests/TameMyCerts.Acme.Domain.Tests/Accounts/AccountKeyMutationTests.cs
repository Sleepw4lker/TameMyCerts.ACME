using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Domain.Tests.Accounts;

/// <summary>
/// Seeded mutations of a JWK the client controls entirely. Whatever arrives, reading it throws
/// nothing, and a key that is read verifies the sample's signature exactly when it is the key that
/// made it: a different key never verifies, and the same key, however it was re-encoded, always
/// does and keeps its thumbprint.
/// </summary>
public sealed class AccountKeyMutationTests
{
    private static readonly byte[] s_signingInput = Encoding.ASCII.GetBytes("protected.payload");

    /// <summary>Each key, its seed, and the fewest mutations that must be read as a key, about half of the fewest measured over several seeds.</summary>
    public static TheoryData<string, int, int> Keys => new()
    {
        { "RSA", 9111, 50 },
        { "P-256", 9112, 4 },
        { "P-384", 9113, 4 },
        { "P-521", 9114, 4 },
        { "ML-DSA-44", 9115, 20 },
        { "ML-DSA-65", 9116, 20 },
        { "ML-DSA-87", 9117, 20 },
    };

    [Theory]
    [MemberData(nameof(Keys))]
    public void A_mutated_JWK_throws_nothing_and_never_verifies_a_signature_its_key_did_not_make(string kind, int seed, int readFloor)
    {
        Assert.SkipWhen(kind.StartsWith("ML-DSA", StringComparison.Ordinal) && !MLDsa.IsSupported, "This host's CNG has no post-quantum support.");
        (string jwk, byte[] spki, byte[] signature, string[] values) = Sample(kind);
        byte[] sample = Encoding.UTF8.GetBytes(jwk);
        string thumbprint = Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(Canonical(jwk))));
        MutationFindings findings = new();
        int read = 0;

        foreach (Mutation mutation in MutationsOf(jwk, sample, values, seed))
        {
            byte[] mutated = mutation.Apply(sample);

            findings.Check(mutation, mutated, () =>
            {
                JsonDocument document;

                try
                {
                    document = JsonDocument.Parse(mutated);
                }
                catch (JsonException)
                {
                    // Not JSON: the request reader refuses the header before a JWK is read.
                    return null;
                }

                using (document)
                {
                    AccountKeyParseResult parsed = AccountKey.Parse(document.RootElement);
                    AccountKeyParseResult certificateKey = AccountKey.ParseCertificateKey(document.RootElement);
                    read += parsed.IsValid || certificateKey.IsValid ? 1 : 0;

                    return Judge(parsed, spki, signature, thumbprint, "Parse")
                        ?? Judge(certificateKey, spki, signature, thumbprint, "ParseCertificateKey");
                }
            });
        }

        findings.AssertNone(minimum: 200);

        // Keys that are read are the ones the oracle judges: a reader that refused them all would leave it unrun.
        Assert.InRange(read, readFloor, findings.Checked);
    }

    private static string? Judge(AccountKeyParseResult result, byte[] spki, byte[] signature, string thumbprint, string reader)
    {
        if (!result.IsValid)
        {
            return null;
        }

        bool same = result.Key.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(spki);
        bool verifies = result.Key.Verify(s_signingInput, signature);

        if (same != verifies)
        {
            return same
                ? $"{reader} read the signing key and it does not verify its own signature"
                : $"{reader} read a different key, and it verifies the sample's signature";
        }

        return same && result.Key.Thumbprint != thumbprint
            ? $"{reader} read the signing key with the thumbprint {result.Key.Thumbprint}, not {thumbprint}"
            : null;
    }

    private static IEnumerable<Mutation> MutationsOf(string jwk, byte[] sample, string[] values, int seed)
    {
        IEnumerable<Mutation> mutations = Mutator.JsonMembers(jwk).Concat(Mutator.Bytes(sample, seed, 150));

        foreach (string member in values)
        {
            string encoded = JsonNode.Parse(jwk)![member]!.GetValue<string>();
            byte[] decoded = Base64Url.DecodeFromChars(encoded);

            mutations = mutations
                .Concat(Mutator.Base64UrlReencodings(encoded).Select(inner => InMember(inner, member, decoded: false)))
                .Concat(Mutator.Bytes(decoded, seed + member[0], 40).Select(inner => InMember(inner, member, decoded: true)))
                .Concat(Mutator.Truncations(decoded, 3).Select(inner => InMember(inner, member, decoded: true)));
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

    /// <summary>
    /// The JWK of a key that is the same on every run, its SubjectPublicKeyInfo, its signature over
    /// the signing input, and the members that carry key material.
    /// </summary>
    private static (string Jwk, byte[] Spki, byte[] Signature, string[] Values) Sample(string kind)
    {
        if (kind is "RSA")
        {
            using var rsa = RSA.Create(WeakRsaKeys.FermatResistantNeighbours());
            RSAParameters parameters = rsa.ExportParameters(includePrivateParameters: false);

            return (
                $$"""{"kty":"RSA","n":"{{Base64Url.EncodeToString(parameters.Modulus)}}","e":"{{Base64Url.EncodeToString(parameters.Exponent)}}"}""",
                rsa.ExportSubjectPublicKeyInfo(),
                rsa.SignData(s_signingInput, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
                ["n", "e"]);
        }

        if (kind.StartsWith("ML-DSA", StringComparison.Ordinal))
        {
            // A seed derived from the parameter set's name (RFC 9964 §4: the private key is the seed).
            using var mlDsa = MLDsa.ImportMLDsaPrivateSeed(AkpAccountKeyTests.PlatformAlgorithm(kind), SHA256.HashData(Encoding.ASCII.GetBytes(kind)));

            return (
                AkpAccountKeyTests.JwkOf(mlDsa, kind),
                AkpAccountKeyTests.SubjectPublicKeyInfoOf(kind, mlDsa.ExportMLDsaPublicKey()),
                mlDsa.SignData(s_signingInput),
                ["pub"]);
        }

        (ECCurve curve, HashAlgorithmName hash, int length) = kind switch
        {
            "P-256" => (ECCurve.NamedCurves.nistP256, HashAlgorithmName.SHA256, 32),
            "P-384" => (ECCurve.NamedCurves.nistP384, HashAlgorithmName.SHA384, 48),
            _ => (ECCurve.NamedCurves.nistP521, HashAlgorithmName.SHA512, 66),
        };

        // A private scalar derived from the curve's name, below every order by its leading octets.
        byte[] scalar = [0x00, 0x01, .. SHA512.HashData(Encoding.ASCII.GetBytes(kind))];
        using var ecdsa = ECDsa.Create(new ECParameters { Curve = curve, D = scalar[^length..] });
        ECParameters point = ecdsa.ExportParameters(includePrivateParameters: false);

        return (
            $$"""{"kty":"EC","crv":"{{kind}}","x":"{{Base64Url.EncodeToString(point.Q.X)}}","y":"{{Base64Url.EncodeToString(point.Q.Y)}}"}""",
            ecdsa.ExportSubjectPublicKeyInfo(),
            ecdsa.SignData(s_signingInput, hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation),
            ["x", "y"]);
    }

    /// <summary>The RFC 7638 form of the sample, built here rather than by the code under test.</summary>
    private static string Canonical(string jwk)
    {
        JsonObject json = JsonNode.Parse(jwk)!.AsObject();

        return json["kty"]!.GetValue<string>() switch
        {
            "RSA" => $$"""{"e":"{{json["e"]}}","kty":"RSA","n":"{{json["n"]}}"}""",
            "AKP" => $$"""{"alg":"{{json["alg"]}}","kty":"AKP","pub":"{{json["pub"]}}"}""",
            _ => $$"""{"crv":"{{json["crv"]}}","kty":"EC","x":"{{json["x"]}}","y":"{{json["y"]}}"}""",
        };
    }
}
