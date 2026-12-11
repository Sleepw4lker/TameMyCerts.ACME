using System.Formats.Asn1;
using System.Security.Cryptography;

namespace TameMyCerts.Acme.Tests;

/// <summary>
/// A certificate whose TBSCertificate a mutation changed and a key then signed again, so that the
/// mutation reaches the reading of its extensions with a signature that still verifies. Any client
/// can make one: a Validation Certificate is signed by the client's own key, and a certificate
/// presented for revocation by whatever key the client likes.
/// </summary>
public static class ResignedCertificate
{
    private const string Sha256WithRsaEncryption = "1.2.840.113549.1.1.11";

    /// <summary>The TBSCertificate of a certificate, the part its signature covers.</summary>
    public static byte[] TbsOf(byte[] certificate) =>
        new AsnReader(certificate, AsnEncodingRules.DER).ReadSequence().ReadEncodedValue().ToArray();

    /// <summary>The mutation applied to the TBSCertificate, which the key then signs again.</summary>
    public static Mutation Of(Mutation inner, byte[] tbs, RSA key) =>
        new(inner.Seed, inner.Iteration, "TBSCertificate re-signed after: " + inner.Kind, _ => Sign(inner.Apply(tbs), key));

    /// <summary>
    /// A certificate around the given bytes as its TBSCertificate, whatever they are, with an RSA
    /// PKCS#1 v1.5 SHA-256 signature over them: written by hand, because the platform's writer
    /// checks what it is handed. PKCS#1 v1.5 signs deterministically, so the same bytes give the
    /// same certificate on every run.
    /// </summary>
    public static byte[] Sign(byte[] tbs, RSA key)
    {
        AsnWriter algorithm = new(AsnEncodingRules.DER);

        using (algorithm.PushSequence())
        {
            algorithm.WriteObjectIdentifier(Sha256WithRsaEncryption);
            algorithm.WriteNull();
        }

        AsnWriter signature = new(AsnEncodingRules.DER);
        signature.WriteBitString(key.SignData(tbs, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

        // The SEQUENCE's header is an OCTET STRING's but for its tag, and the writer does not
        // check what an OCTET STRING holds.
        AsnWriter sequence = new(AsnEncodingRules.DER);
        sequence.WriteOctetString([.. tbs, .. algorithm.Encode(), .. signature.Encode()]);
        byte[] encoded = sequence.Encode();
        encoded[0] = 0x30;

        return encoded;
    }
}
