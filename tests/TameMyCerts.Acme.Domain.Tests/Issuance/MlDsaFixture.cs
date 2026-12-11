using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Domain.Tests.Issuance;

/// <summary>
/// A PKCS#10 request for an ML-DSA-65 key, made once on a host with post-quantum CNG and kept as
/// bytes, so that reading one is tested on every host and verifying one wherever the platform can.
/// It names www.example.test and carries no subject.
/// </summary>
internal static class MlDsaFixture
{
    /// <summary>The request, DER encoded.</summary>
    public static byte[] SigningRequest => Convert.FromBase64String(Base64);

    /// <summary>The key the request is for, as a DER SubjectPublicKeyInfo.</summary>
    public static byte[] SubjectPublicKeyInfo => System.Security.Cryptography.X509Certificates.CertificateRequest
        .LoadSigningRequest(SigningRequest, System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.X509Certificates.CertificateRequestLoadOptions.SkipSignatureValidation)
        .PublicKey.ExportSubjectPublicKeyInfo();

    public const KeyAlgorithm Algorithm = KeyAlgorithm.MlDsa65;

    private const string Base64 =
        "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";
}
