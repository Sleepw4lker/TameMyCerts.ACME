using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TameMyCerts.Acme.Domain.Tests.Issuance;

namespace TameMyCerts.Acme.Domain.Tests;

/// <summary>
/// Two SubjectPublicKeyInfo encodings are the same key when the key is the same, whichever way it
/// was written, and only then. The encodings are built here, so that each case states the one thing
/// that differs.
/// </summary>
public sealed class PublicKeyValueTests
{
    private const string MlDsa44 = "2.16.840.1.101.3.4.3.17";
    private const string MlDsa65 = "2.16.840.1.101.3.4.3.18";

    [Fact]
    public void An_RSA_key_is_the_same_with_or_without_the_NULL_parameters()
    {
        using var key = RSA.Create(2048);
        byte[] withNull = key.ExportSubjectPublicKeyInfo();
        byte[] withoutNull = TestPki.RsaKeyWithoutNullParameters(key).ExportSubjectPublicKeyInfo();

        Assert.NotEqual(withNull.Length, withoutNull.Length);
        Assert.True(PublicKeyValue.AreSame(withNull, withoutNull));
        Assert.True(PublicKeyValue.AreSame(withoutNull, withNull));
    }

    [Fact]
    public void RSA_keys_differing_in_the_modulus_or_the_exponent_are_different_keys()
    {
        using var key = RSA.Create(2048);
        using var other = RSA.Create(2048);
        RSAParameters parameters = key.ExportParameters(includePrivateParameters: false);

        Assert.False(PublicKeyValue.AreSame(key.ExportSubjectPublicKeyInfo(), other.ExportSubjectPublicKeyInfo()));
        Assert.False(PublicKeyValue.AreSame(
            key.ExportSubjectPublicKeyInfo(),
            Spki("1.2.840.113549.1.1.1", NullParameters(), RsaPublicKey(parameters.Modulus!, [0x03]))));
    }

    [Fact]
    public void An_EC_key_is_the_same_key_only_on_the_same_curve_at_the_same_point()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] spki = key.ExportSubjectPublicKeyInfo();
        byte[] point = new PublicKey(key).EncodedKeyValue.RawData;

        Assert.True(PublicKeyValue.AreSame(spki, PublicKey.CreateFromSubjectPublicKeyInfo(spki, out _).ExportSubjectPublicKeyInfo()));
        Assert.False(PublicKeyValue.AreSame(spki, other.ExportSubjectPublicKeyInfo()));
        Assert.False(PublicKeyValue.AreSame(spki, Spki("1.2.840.10045.2.1", ObjectIdentifier("1.3.132.0.34"), point)));
    }

    [Fact]
    public void An_ML_DSA_key_is_the_same_key_only_in_the_same_parameter_set_with_the_same_public_key()
    {
        byte[] publicKey = [.. Enumerable.Range(0, 64).Select(i => (byte)i)];
        byte[] otherPublicKey = [.. publicKey[..^1], 0xFF];

        Assert.True(PublicKeyValue.AreSame(Spki(MlDsa65, null, publicKey), Spki(MlDsa65, null, publicKey)));
        Assert.False(PublicKeyValue.AreSame(Spki(MlDsa65, null, publicKey), Spki(MlDsa65, null, otherPublicKey)));
        Assert.False(PublicKeyValue.AreSame(Spki(MlDsa65, null, publicKey), Spki(MlDsa44, null, publicKey)));
    }

    [Fact]
    public void Keys_of_different_algorithms_are_different_keys()
    {
        using var rsa = RSA.Create(2048);
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        Assert.False(PublicKeyValue.AreSame(rsa.ExportSubjectPublicKeyInfo(), ec.ExportSubjectPublicKeyInfo()));
    }

    [Fact]
    public void An_encoding_that_holds_no_key_is_the_same_as_nothing()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] spki = key.ExportSubjectPublicKeyInfo();
        byte[] broken = [0x30, 0x03, 0x02, 0x01, 0x00];

        Assert.False(PublicKeyValue.AreSame(broken, broken));
        Assert.False(PublicKeyValue.AreSame(broken, spki));
        Assert.False(PublicKeyValue.AreSame(spki, broken));
    }

    private static byte[] Spki(string oid, byte[]? parameters, byte[] key)
    {
        AsnWriter writer = new(AsnEncodingRules.DER);
        writer.PushSequence();
        writer.PushSequence();
        writer.WriteObjectIdentifier(oid);

        if (parameters is not null)
        {
            writer.WriteEncodedValue(parameters);
        }

        writer.PopSequence();
        writer.WriteBitString(key);
        writer.PopSequence();

        return writer.Encode();
    }

    private static byte[] NullParameters()
    {
        AsnWriter writer = new(AsnEncodingRules.DER);
        writer.WriteNull();

        return writer.Encode();
    }

    private static byte[] ObjectIdentifier(string oid)
    {
        AsnWriter writer = new(AsnEncodingRules.DER);
        writer.WriteObjectIdentifier(oid);

        return writer.Encode();
    }

    private static byte[] RsaPublicKey(byte[] modulus, byte[] exponent)
    {
        AsnWriter writer = new(AsnEncodingRules.DER);
        writer.PushSequence();
        writer.WriteIntegerUnsigned(modulus);
        writer.WriteIntegerUnsigned(exponent);
        writer.PopSequence();

        return writer.Encode();
    }
}
