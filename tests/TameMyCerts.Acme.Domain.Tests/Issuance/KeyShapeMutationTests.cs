using System.Formats.Asn1;
using System.Security.Cryptography;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Tests.Accounts;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Domain.Tests.Issuance;

/// <summary>
/// Seeded mutations of a SubjectPublicKeyInfo of every kind a CSR can carry: RSA, ECDSA on each named
/// curve, on explicit parameters, on no parameters and on a curve no Certificate Template can name,
/// and ML-DSA of each parameter set. Reading the shape throws nothing but the
/// <see cref="AsnContentException"/> the CSR reader answers as a malformed key, and a shape it
/// matches is the algorithm, curve and size the platform reads, wherever the platform reads the key
/// at all.
/// </summary>
public sealed class KeyShapeMutationTests
{
    private const string MlDsa44 = "2.16.840.1.101.3.4.3.17";
    private const string MlDsa87 = "2.16.840.1.101.3.4.3.19";

    /// <summary>
    /// Each key, its seed, and the fewest mutations whose shape must be compared with the platform's
    /// reading, about half of the fewest measured over several seeds. A key no template can name
    /// is never matched, and a mutated EC point is one the platform rarely imports, so their floor is
    /// none; an ML-DSA key needs none where the platform cannot read ML-DSA.
    /// </summary>
    public static TheoryData<string, int, int> Keys => new()
    {
        { "RSA", 112101, 35 },
        { "P-256", 112111, 0 },
        { "P-384", 112121, 0 },
        { "P-521", 112131, 2 },
        { "P-256 with explicit parameters", 112141, 0 },
        { "EC without parameters", 112151, 0 },
        { "EC on brainpoolP256r1", 112161, 0 },
        { "ML-DSA-44", 112171, 75 },
        { "ML-DSA-65", 112181, 35 },
        { "ML-DSA-87", 112191, 75 },
    };

    [Theory]
    [MemberData(nameof(Keys))]
    public void A_mutated_key_is_read_as_the_platform_reads_it_or_not_matched_and_never_throws_anything_else(string kind, int seed, int comparedFloor)
    {
        byte[] sample = Sample(kind);
        MutationFindings findings = new();
        int compared = 0;

        IEnumerable<Mutation> mutations = Mutator.Bytes(sample, seed, 200)
            .Concat(Mutator.DerLengths(sample, seed + 1, 150))
            .Concat(Mutator.Truncations(sample, 16));

        foreach (Mutation mutation in mutations)
        {
            byte[] mutated = mutation.Apply(sample);

            findings.Check(mutation, mutated, () =>
            {
                string? fault = Judge(mutated, out bool reachedPlatform);
                compared += reachedPlatform ? 1 : 0;

                return fault;
            });
        }

        findings.AssertNone(minimum: 370);

        // Shapes compared with the platform's reading are the ones the oracle judges: a reader that
        // matched none would leave it unrun. An ML-DSA key only reaches it where the platform reads ML-DSA.
        Assert.InRange(compared, kind.StartsWith("ML-DSA", StringComparison.Ordinal) && !MLDsa.IsSupported ? 0 : comparedFloor, findings.Checked);
    }

    /// <summary>What is wrong with how the key was read, or null when nothing is.</summary>
    internal static string? Judge(byte[] mutated) => Judge(mutated, out _);

    /// <summary>
    /// What is wrong with how the key was read, or null when nothing is; <paramref name="compared"/>
    /// says whether the shape was matched and compared with the platform's reading.
    /// </summary>
    private static string? Judge(byte[] mutated, out bool compared)
    {
        compared = false;
        KeyShape shape;

        try
        {
            shape = KeyShape.Of(mutated);
        }
        catch (AsnContentException)
        {
            // What CertificateSigningRequest.Parse answers as a key that is not well-formed.
            return null;
        }

        if (KeyShape.Recorded(shape.AlgorithmOid, shape.RsaKeySize) != shape)
        {
            return $"read {shape}, which an Issuance Record would keep as {KeyShape.Recorded(shape.AlgorithmOid, shape.RsaKeySize)}";
        }

        // Not matched is always allowed, and so is a shape the platform cannot check: the CSR
        // reader goes on to refuse a key the platform cannot use, or a signature it cannot verify.
        // An RSA modulus that is not positive is what CertificateSigningRequest.Parse refuses
        // before any template is matched (RFC 8017 A.1.1), so its size is never matched (#1191).
        if (shape.Algorithm is null
            || (shape.Algorithm is KeyAlgorithm.Rsa && !HasPositiveModulus(mutated))
            || ReferenceKeyShape.Of(mutated) is not { } reference)
        {
            return null;
        }

        (KeyAlgorithm? algorithm, int rsaKeySize) = reference;
        compared = true;

        return shape.Algorithm == algorithm && shape.RsaKeySize == rsaKeySize
            ? null
            : $"read {shape.Describe()} where the platform reads {(algorithm is null ? "a key no template can name" : algorithm is KeyAlgorithm.Rsa ? $"RSA {rsaKeySize}" : KeyAlgorithms.Describe(algorithm.Value))}";
    }

    /// <summary>
    /// Whether the RSAPublicKey in the SubjectPublicKeyInfo has a positive modulus, read here
    /// rather than through the product's reader. Only asked once <see cref="KeyShape.Of"/> has read
    /// the same RSAPublicKey as DER.
    /// </summary>
    private static bool HasPositiveModulus(byte[] subjectPublicKeyInfo)
    {
        AsnReader info = new AsnReader(subjectPublicKeyInfo, AsnEncodingRules.DER).ReadSequence();
        info.ReadSequence();
        byte[] rsaPublicKey = info.ReadBitString(out _);

        return new AsnReader(rsaPublicKey, AsnEncodingRules.DER).ReadSequence().ReadInteger().Sign > 0;
    }

    private static byte[] Sample(string kind)
    {
        switch (kind)
        {
            case "RSA":
                using (var rsa = RSA.Create(WeakRsaKeys.FermatResistantNeighbours()))
                {
                    return rsa.ExportSubjectPublicKeyInfo();
                }

            case "P-256" or "P-384" or "P-521":
                using (var ecdsa = ECDsa.Create(ECCurve.CreateFromFriendlyName("nist" + kind.Replace("-", string.Empty, StringComparison.Ordinal))))
                {
                    return ecdsa.ExportSubjectPublicKeyInfo();
                }

            case "P-256 with explicit parameters":
                using (var named = ECDsa.Create(ECCurve.NamedCurves.nistP256))
                using (var explicitCurve = ECDsa.Create(named.ExportExplicitParameters(includePrivateParameters: false)))
                {
                    return explicitCurve.ExportSubjectPublicKeyInfo();
                }

            case "EC without parameters":
                using (var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256))
                {
                    // RFC 5480 §2.1.1 makes the parameters mandatory; this one leaves them out.
                    AsnReader info = new AsnReader(ecdsa.ExportSubjectPublicKeyInfo(), AsnEncodingRules.DER).ReadSequence();
                    info.ReadSequence();

                    return SubjectPublicKeyInfo("1.2.840.10045.2.1", info.ReadBitString(out _));
                }

            case "EC on brainpoolP256r1":
                using (var ecdsa = ECDsa.Create(ECCurve.NamedCurves.brainpoolP256r1))
                {
                    return ecdsa.ExportSubjectPublicKeyInfo();
                }

            case "ML-DSA-65":
                return MlDsaFixture.SubjectPublicKeyInfo;

            default:
                // ML-DSA-44 and ML-DSA-87 by their identifiers, with a key of the length the
                // parameter set has (FIPS 204 table 2), so that the platform can read them where it
                // supports ML-DSA.
                return kind is "ML-DSA-44"
                    ? SubjectPublicKeyInfo(MlDsa44, new byte[1312])
                    : SubjectPublicKeyInfo(MlDsa87, new byte[2592]);
        }
    }

    private static byte[] SubjectPublicKeyInfo(string algorithm, byte[] key)
    {
        AsnWriter writer = new(AsnEncodingRules.DER);

        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(algorithm);
            }

            writer.WriteBitString(key);
        }

        return writer.Encode();
    }
}
