using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace TameMyCerts.Acme.Server.Tests.Harness;

/// <summary>Signs with RSA PKCS#1 v1.5 and SHA-256 but states any signature algorithm identifier the test wants the request to carry.</summary>
internal sealed class LabelledSignatureGenerator(RSA key, string signatureAlgorithm) : X509SignatureGenerator
{
    private readonly X509SignatureGenerator _inner = CreateForRSA(key, RSASignaturePadding.Pkcs1);

    public override byte[] GetSignatureAlgorithmIdentifier(HashAlgorithmName hashAlgorithm)
    {
        AsnWriter writer = new(AsnEncodingRules.DER);
        writer.PushSequence();
        writer.WriteObjectIdentifier(signatureAlgorithm);
        writer.WriteNull();
        writer.PopSequence();

        return writer.Encode();
    }

    public override byte[] SignData(byte[] data, HashAlgorithmName hashAlgorithm) => _inner.SignData(data, hashAlgorithm);

    protected override PublicKey BuildPublicKey() => _inner.PublicKey;
}
