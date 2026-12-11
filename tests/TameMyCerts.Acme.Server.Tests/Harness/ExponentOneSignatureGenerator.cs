using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace TameMyCerts.Acme.Server.Tests.Harness;

/// <summary>
/// Signs as the holder of an RSA key with the given modulus and public exponent 1 would, which
/// takes no private key: with e = 1 the signature is the EMSA-PKCS1-v1_5 encoding of the hash
/// itself (RFC 8017 §9.2), computed from public data alone.
/// </summary>
internal sealed class ExponentOneSignatureGenerator(byte[] modulus) : X509SignatureGenerator
{
    /// <summary>The DigestInfo prefix of a SHA-256 hash (RFC 8017 §9.2, note 1).</summary>
    private static readonly byte[] s_sha256DigestInfoPrefix = Convert.FromHexString("3031300D060960864801650304020105000420");

    public override byte[] GetSignatureAlgorithmIdentifier(HashAlgorithmName hashAlgorithm)
    {
        // sha256WithRSAEncryption, with the NULL parameters RFC 4055 asks for.
        AsnWriter writer = new(AsnEncodingRules.DER);
        writer.PushSequence();
        writer.WriteObjectIdentifier("1.2.840.113549.1.1.11");
        writer.WriteNull();
        writer.PopSequence();

        return writer.Encode();
    }

    public override byte[] SignData(byte[] data, HashAlgorithmName hashAlgorithm)
    {
        byte[] hash = SHA256.HashData(data);
        byte[] encoded = new byte[modulus.Length];
        int padding = encoded.Length - 3 - s_sha256DigestInfoPrefix.Length - hash.Length;
        encoded[1] = 0x01;
        encoded.AsSpan(2, padding).Fill(0xFF);
        s_sha256DigestInfoPrefix.CopyTo(encoded, 3 + padding);
        hash.CopyTo(encoded, 3 + padding + s_sha256DigestInfoPrefix.Length);

        return encoded;
    }

    protected override PublicKey BuildPublicKey()
    {
        AsnWriter rsaPublicKey = new(AsnEncodingRules.DER);
        rsaPublicKey.PushSequence();
        rsaPublicKey.WriteIntegerUnsigned(modulus);
        rsaPublicKey.WriteInteger(1);
        rsaPublicKey.PopSequence();

        AsnWriter parameters = new(AsnEncodingRules.DER);
        parameters.WriteNull();

        return new PublicKey(
            new Oid("1.2.840.113549.1.1.1"),
            new AsnEncodedData(parameters.Encode()),
            new AsnEncodedData(rsaPublicKey.Encode()));
    }
}
