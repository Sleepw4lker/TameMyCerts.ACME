using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace TameMyCerts.Acme.CertificationAuthority.Tests.Fakes;

/// <summary>A two-tier PKI that issues one certificate, so that a scripted ADCS answer has real DER and a real PKCS#7 in it.</summary>
internal sealed class TestPki : IDisposable
{
    private static readonly DateTimeOffset s_notBefore = new(2026, 3, 1, 12, 0, 0, TimeSpan.Zero);

    private readonly ECDsa _rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly ECDsa _issuingKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly ECDsa _leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public TestPki()
    {
        CertificateRequest root = new(new X500DistinguishedName("CN=Test Root"), _rootKey, HashAlgorithmName.SHA256);
        root.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        Root = root.CreateSelfSigned(s_notBefore, s_notBefore.AddYears(20));

        CertificateRequest issuing = new(new X500DistinguishedName("CN=Test Issuing"), _issuingKey, HashAlgorithmName.SHA256);
        issuing.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        Issuing = issuing.Create(Root, s_notBefore, s_notBefore.AddYears(10), [0x01]).CopyWithPrivateKey(_issuingKey);

        CertificateRequest leaf = new(new X500DistinguishedName("CN=www.example.test"), _leafKey, HashAlgorithmName.SHA256);
        Leaf = leaf.Create(Issuing, s_notBefore, s_notBefore.AddYears(1), [0x02, 0x03]);
    }

    public X509Certificate2 Root { get; }

    public X509Certificate2 Issuing { get; }

    public X509Certificate2 Leaf { get; }

    /// <summary>The PKCS#7 ADCS hands back with the chain flag: the certificate and its issuers up to the root, in the order the CA felt like.</summary>
    public byte[] Pkcs7Chain() =>
        new X509Certificate2Collection { Root, Leaf, Issuing }.Export(X509ContentType.Pkcs7)!;

    /// <summary>A CSR signed by the leaf key, the way a client sends it.</summary>
    public byte[] SigningRequest() =>
        new CertificateRequest(new X500DistinguishedName("CN=www.example.test"), _leafKey, HashAlgorithmName.SHA256)
            .CreateSigningRequest();

    public void Dispose()
    {
        Root.Dispose();
        Issuing.Dispose();
        Leaf.Dispose();
        _rootKey.Dispose();
        _issuingKey.Dispose();
        _leafKey.Dispose();
    }
}
