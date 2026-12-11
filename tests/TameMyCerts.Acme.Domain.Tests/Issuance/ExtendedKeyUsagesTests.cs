using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Domain.Tests.Issuance;

/// <summary>
/// The extended key usages a CSR asks for or a certificate carries, read from its extended key
/// usage extension the same way for both, and without throwing on one that is not valid DER.
/// </summary>
public sealed class ExtendedKeyUsagesTests
{
    private const string ServerAuthentication = "1.3.6.1.5.5.7.3.1";
    private const string CertificateRequestAgent = "1.3.6.1.4.1.311.20.2.1";

    private static X509EnhancedKeyUsageExtension Extension(params string[] usages)
    {
        OidCollection oids = [];

        foreach (string usage in usages)
        {
            oids.Add(new Oid(usage));
        }

        return new X509EnhancedKeyUsageExtension(oids, critical: false);
    }

    private static X509Extension Raw(params byte[] value) => new(ExtendedKeyUsages.ExtensionOid, value, critical: false);

    public static TheoryData<byte[]> Malformed => new()
    {
        // An object identifier whose length runs past the SEQUENCE: the probe of #997.
        new byte[] { 0x30, 0x03, 0x06, 0x05, 0x2B },
        // Bytes after the SEQUENCE.
        new byte[] { 0x30, 0x03, 0x06, 0x01, 0x2B, 0x04, 0x00 },
        // An empty object identifier.
        new byte[] { 0x30, 0x02, 0x06, 0x00 },
        // Something other than an object identifier inside.
        new byte[] { 0x30, 0x02, 0x05, 0x00 },
        // Something other than a SEQUENCE.
        new byte[] { 0x04, 0x00 },
    };

    [Fact]
    public void Reads_every_key_purpose_of_a_certificate_as_the_store_hands_it_over()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateRequest request = new("CN=Request Agent", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(Extension(CertificateRequestAgent, ServerAuthentication));
        using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));

        Assert.Equal(new HashSet<string> { CertificateRequestAgent, ServerAuthentication }, ExtendedKeyUsages.Read(certificate.Extensions));
        Assert.Equal(new HashSet<string> { CertificateRequestAgent, ServerAuthentication }, ExtendedKeyUsages.CarriedBy(certificate.Extensions));
    }

    [Fact]
    public void Without_the_extension_there_are_none()
    {
        X509Extension keyUsage = new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true);

        Assert.Empty(ExtendedKeyUsages.Read([keyUsage])!);
        Assert.Empty(ExtendedKeyUsages.CarriedBy([keyUsage]));
    }

    [Theory]
    [MemberData(nameof(Malformed))]
    public void An_extension_that_is_not_valid_DER_is_reported_not_thrown(byte[] value)
    {
        Assert.Null(ExtendedKeyUsages.Read([Extension(ServerAuthentication), Raw(value)]));
    }

    [Theory]
    [MemberData(nameof(Malformed))]
    public void A_certificate_whose_extension_is_not_valid_DER_carries_none(byte[] value)
    {
        // A Request Agent Certificate that cannot be seen to be one is not one, even when another
        // extension before it was read.
        Assert.Empty(ExtendedKeyUsages.CarriedBy([Extension(CertificateRequestAgent), Raw(value)]));
    }
}
