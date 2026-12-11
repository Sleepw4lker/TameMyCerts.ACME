using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace TameMyCerts.Acme.Server.Tests.Fakes;

/// <summary>The certificates a Certification Authority's directory object holds, as a root and as a subordinate would have them.</summary>
public static class CertificationAuthorityCertificates
{
    private static readonly DateTimeOffset s_start = new(2025, 1, 1, 0, 0, 0, TimeSpan.Zero);

    /// <summary>A certificate that signed itself: a root issuing directly.</summary>
    public static byte[] Root()
    {
        using var key = RSA.Create(2048);
        CertificateRequest request = new("CN=Contoso Root CA", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using X509Certificate2 certificate = request.CreateSelfSigned(s_start, s_start.AddYears(10));

        return certificate.RawData;
    }

    /// <summary>A certificate issued by another authority: a subordinate Certification Authority.</summary>
    public static byte[] Subordinate() => Subordinate(s_start.AddYears(5));

    /// <summary>A subordinate Certification Authority's certificate that expires at <paramref name="notAfter"/>.</summary>
    public static byte[] Subordinate(DateTimeOffset notAfter)
    {
        using var rootKey = RSA.Create(2048);
        using var key = RSA.Create(2048);
        CertificateRequest request = new("CN=Contoso Issuing CA", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        using X509Certificate2 certificate = request.Create(
            new X500DistinguishedName("CN=Contoso Root CA"),
            X509SignatureGenerator.CreateForRSA(rootKey, RSASignaturePadding.Pkcs1),
            s_start,
            notAfter,
            [1, 2, 3, 4]);

        return certificate.RawData;
    }
}
