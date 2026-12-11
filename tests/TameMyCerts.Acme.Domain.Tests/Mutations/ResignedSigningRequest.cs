using System.Formats.Asn1;
using System.Security.Cryptography;

namespace TameMyCerts.Acme.Tests;

/// <summary>
/// A CSR whose CertificationRequestInfo a mutation changed and the key then signed again, so that
/// the mutation gets past the signature check into everything read after it. Any client can send
/// one: it holds the key its CSR is for.
/// </summary>
public static class ResignedSigningRequest
{
    private const string Sha256WithRsaEncryption = "1.2.840.113549.1.1.11";
    private const string EcdsaWithSha256 = "1.2.840.10045.4.3.2";
    private const string EcdsaWithSha384 = "1.2.840.10045.4.3.3";
    private const string EcdsaWithSha512 = "1.2.840.10045.4.3.4";

    /// <summary>The CertificationRequestInfo of a CSR, the part its signature covers.</summary>
    public static byte[] InfoOf(byte[] signingRequest) =>
        new AsnReader(signingRequest, AsnEncodingRules.DER).ReadSequence().ReadEncodedValue().ToArray();

    /// <summary>The mutation applied to the CertificationRequestInfo, which the key then signs again.</summary>
    public static Mutation Of(Mutation inner, byte[] info, RSA key) =>
        new(inner.Seed, inner.Iteration, "CertificationRequestInfo re-signed after: " + inner.Kind, _ => Sign(inner.Apply(info), key));

    /// <inheritdoc cref="Of(Mutation, byte[], RSA)"/>
    public static Mutation Of(Mutation inner, byte[] info, ECDsa key) =>
        new(inner.Seed, inner.Iteration, "CertificationRequestInfo re-signed after: " + inner.Kind, _ => Sign(inner.Apply(info), key));

    /// <inheritdoc cref="Of(Mutation, byte[], RSA)"/>
    public static Mutation Of(Mutation inner, byte[] info, MLDsa key) =>
        new(inner.Seed, inner.Iteration, "CertificationRequestInfo re-signed after: " + inner.Kind, _ => Sign(inner.Apply(info), key));

    /// <summary>
    /// A CSR around the given bytes as its CertificationRequestInfo, whatever they are, with an
    /// RSA PKCS#1 v1.5 SHA-256 signature over them: written by hand, because the platform's writer
    /// checks what it is handed.
    /// </summary>
    public static byte[] Sign(byte[] info, RSA key) =>
        Wrap(info, Sha256WithRsaEncryption, withNullParameters: true, key.SignData(info, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

    /// <summary>
    /// The same with an ECDSA signature, its hash chosen by the curve's size as clients choose it
    /// (RFC 5758 §3.2: the parameters are absent).
    /// </summary>
    public static byte[] Sign(byte[] info, ECDsa key)
    {
        (string oid, HashAlgorithmName hash) = key.KeySize switch
        {
            <= 256 => (EcdsaWithSha256, HashAlgorithmName.SHA256),
            <= 384 => (EcdsaWithSha384, HashAlgorithmName.SHA384),
            _ => (EcdsaWithSha512, HashAlgorithmName.SHA512),
        };

        return Wrap(info, oid, withNullParameters: false, key.SignData(info, hash, DSASignatureFormat.Rfc3279DerSequence));
    }

    /// <summary>
    /// The same with a pure ML-DSA signature, named by the parameter set's own identifier with the
    /// parameters absent, as the platform's own writer names it.
    /// </summary>
    public static byte[] Sign(byte[] info, MLDsa key) =>
        Wrap(
            info,
            key.Algorithm.Name switch
            {
                "ML-DSA-44" => "2.16.840.1.101.3.4.3.17",
                "ML-DSA-65" => "2.16.840.1.101.3.4.3.18",
                _ => "2.16.840.1.101.3.4.3.19",
            },
            withNullParameters: false,
            key.SignData(info));

    private static byte[] Wrap(byte[] info, string algorithmOid, bool withNullParameters, byte[] signatureValue)
    {
        AsnWriter algorithm = new(AsnEncodingRules.DER);

        using (algorithm.PushSequence())
        {
            algorithm.WriteObjectIdentifier(algorithmOid);

            if (withNullParameters)
            {
                algorithm.WriteNull();
            }
        }

        AsnWriter signature = new(AsnEncodingRules.DER);
        signature.WriteBitString(signatureValue);

        // The SEQUENCE's header is an OCTET STRING's but for its tag, and the writer does not
        // check what an OCTET STRING holds.
        AsnWriter sequence = new(AsnEncodingRules.DER);
        sequence.WriteOctetString([.. info, .. algorithm.Encode(), .. signature.Encode()]);
        byte[] encoded = sequence.Encode();
        encoded[0] = 0x30;

        return encoded;
    }
}
