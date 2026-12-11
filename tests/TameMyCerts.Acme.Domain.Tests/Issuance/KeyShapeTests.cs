using System.Formats.Asn1;
using System.Security.Cryptography;
using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Domain.Tests.Issuance;

/// <summary>
/// Reading what kind of key a SubjectPublicKeyInfo holds, from the encoding alone, so that a key
/// this host cannot handle is still recognised for what it is.
/// </summary>
public sealed class KeyShapeTests
{
    [Theory]
    [InlineData(2048)]
    [InlineData(3072)]
    [InlineData(4096)]
    public void An_RSA_key_is_read_with_its_modulus_size(int bits)
    {
        using var key = RSA.Create(bits);

        var shape = KeyShape.Of(key.ExportSubjectPublicKeyInfo());

        Assert.Equal(KeyAlgorithm.Rsa, shape.Algorithm);
        Assert.Equal(bits, shape.RsaKeySize);
        Assert.Equal($"RSA {bits}", shape.Describe());
    }

    [Theory]
    [InlineData("nistP256", KeyAlgorithm.EcdsaP256, "ECDSA P-256")]
    [InlineData("nistP384", KeyAlgorithm.EcdsaP384, "ECDSA P-384")]
    [InlineData("nistP521", KeyAlgorithm.EcdsaP521, "ECDSA P-521")]
    public void An_ECDSA_key_is_read_with_its_curve(string curve, KeyAlgorithm expected, string described)
    {
        using var key = ECDsa.Create(ECCurve.CreateFromFriendlyName(curve));

        var shape = KeyShape.Of(key.ExportSubjectPublicKeyInfo());

        Assert.Equal(expected, shape.Algorithm);
        Assert.Equal(0, shape.RsaKeySize);
        Assert.Equal(described, shape.Describe());
    }

    [Fact]
    public void An_ML_DSA_key_is_read_from_its_object_identifier_without_asking_the_platform()
    {
        var shape = KeyShape.Of(MlDsaFixture.SubjectPublicKeyInfo);

        Assert.Equal(KeyAlgorithm.MlDsa65, shape.Algorithm);
        Assert.Equal("2.16.840.1.101.3.4.3.18", shape.AlgorithmOid);
        Assert.Equal("ML-DSA-65", shape.Describe());
    }

    [Theory]
    [InlineData("2.16.840.1.101.3.4.3.17", KeyAlgorithm.MlDsa44)]
    [InlineData("2.16.840.1.101.3.4.3.19", KeyAlgorithm.MlDsa87)]
    public void The_other_ML_DSA_parameter_sets_are_known_by_their_object_identifiers(string oid, KeyAlgorithm expected)
    {
        Assert.Equal(expected, KeyShape.Of(SubjectPublicKeyInfo(oid, parameters: null)).Algorithm);
    }

    [Fact]
    public void An_EC_key_on_a_curve_no_template_can_name_is_not_matched_and_says_which_curve()
    {
        // brainpoolP256r1: a named curve, but not one of the three AD CS templates state.
        var shape = KeyShape.Of(SubjectPublicKeyInfo("1.2.840.10045.2.1", "1.3.36.3.3.2.8.1.1.7"));

        Assert.Null(shape.Algorithm);
        Assert.Equal("1.2.840.10045.2.1 on curve 1.3.36.3.3.2.8.1.1.7", shape.AlgorithmOid);
        Assert.StartsWith("of an algorithm this ACME Server does not support (1.2.840.10045.2.1 on curve", shape.Describe());
    }

    [Fact]
    public void An_EC_key_without_a_named_curve_is_not_matched()
    {
        // Absent or implicit parameters: RFC 5480 allows them, no Certificate Template names them.
        var absent = KeyShape.Of(SubjectPublicKeyInfo("1.2.840.10045.2.1", parameters: null));
        var implicitly = KeyShape.Of(SubjectPublicKeyInfo("1.2.840.10045.2.1", parameters: null, writer => writer.WriteNull()));

        Assert.Null(absent.Algorithm);
        Assert.Equal("1.2.840.10045.2.1", absent.AlgorithmOid);
        Assert.Null(implicitly.Algorithm);
        Assert.Equal("1.2.840.10045.2.1", implicitly.AlgorithmOid);
    }

    [Fact]
    public void A_key_of_an_algorithm_this_ACME_Server_does_not_know_is_not_matched_and_named_by_its_identifier()
    {
        // Ed25519: a signing key, but one neither AD CS nor any target client issues for.
        var shape = KeyShape.Of(SubjectPublicKeyInfo("1.3.101.112", parameters: null));

        Assert.Null(shape.Algorithm);
        Assert.Equal("of an algorithm this ACME Server does not support (1.3.101.112)", shape.Describe());
    }

    [Fact]
    public void A_key_rebuilt_from_what_an_Issuance_Record_keeps_is_the_key_that_was_read()
    {
        // ADR 0062: the record keeps the algorithm OID and the RSA key size, and a renewal's
        // template is chosen for the key they rebuild.
        using var rsa = RSA.Create(3072);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        KeyShape[] read =
        [
            KeyShape.Of(rsa.ExportSubjectPublicKeyInfo()),
            KeyShape.Of(ecdsa.ExportSubjectPublicKeyInfo()),
            KeyShape.Of(MlDsaFixture.SubjectPublicKeyInfo),
            KeyShape.Of(SubjectPublicKeyInfo("1.3.101.112", parameters: null)),
        ];

        Assert.All(read, shape => Assert.Equal(shape, KeyShape.Recorded(shape.AlgorithmOid, shape.RsaKeySize)));
    }

    /// <summary>A SubjectPublicKeyInfo of the given algorithm with a token key, which nothing here reads.</summary>
    private static byte[] SubjectPublicKeyInfo(string algorithm, string? parameters, Action<AsnWriter>? otherParameters = null)
    {
        AsnWriter writer = new(AsnEncodingRules.DER);
        writer.PushSequence();
        writer.PushSequence();
        writer.WriteObjectIdentifier(algorithm);

        if (parameters is not null)
        {
            writer.WriteObjectIdentifier(parameters);
        }

        otherParameters?.Invoke(writer);

        writer.PopSequence();
        writer.WriteBitString([0x04, 0x01, 0x02]);
        writer.PopSequence();

        return writer.Encode();
    }
}
