using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace TameMyCerts.Acme.Domain.Tests;

/// <summary>
/// A certificate is read only from exactly the DER of one certificate: the platform's loader would
/// take the first certificate out of PEM, BER, or DER with something after it.
/// </summary>
public sealed class DerCertificateTests
{
    [Fact]
    public void The_DER_of_one_certificate_loads_as_that_certificate()
    {
        byte[] der = Certificate();

        using X509Certificate2 loaded = DerCertificate.Load(der);

        Assert.Equal(der, loaded.RawData);
    }

    [Theory]
    [InlineData("nothing")]
    [InlineData("a zero octet after it")]
    [InlineData("a second copy after it")]
    [InlineData("PEM instead of DER")]
    [InlineData("its outer length indefinite")]
    [InlineData("its outer length longer than the bytes")]
    [InlineData("an INTEGER instead of a SEQUENCE")]
    public void Anything_but_exactly_the_DER_of_one_SEQUENCE_cannot_be_read(string spelling)
    {
        byte[] der = Certificate();
        byte[] bytes = spelling switch
        {
            "nothing" => [],
            "a zero octet after it" => [.. der, 0x00],
            "a second copy after it" => [.. der, .. der],
            "PEM instead of DER" => Encoding.ASCII.GetBytes(PemEncoding.WriteString("CERTIFICATE", der)),
            "its outer length indefinite" => [0x30, 0x80, .. ContentsOf(der), 0x00, 0x00],
            "its outer length longer than the bytes" => der[..^1],
            _ => [0x02, 0x01, 0x01],
        };

        CryptographicException refused = Assert.Throws<CryptographicException>(() => DerCertificate.Load(bytes));

        Assert.IsType<AsnContentException>(refused.InnerException);
        Assert.Equal("The bytes are not exactly the DER of one certificate.", refused.Message);
    }

    [Fact]
    public void One_DER_SEQUENCE_that_is_not_a_certificate_is_refused_by_the_platform()
    {
        Assert.Throws<CryptographicException>(() => DerCertificate.Load([0x30, 0x03, 0x02, 0x01, 0x01]));
    }

    [Fact]
    public void A_certificate_with_an_extension_whose_object_identifier_is_not_valid_DER_is_refused()
    {
        // The platform's loader takes it, and reading its extensions would then throw an
        // ArgumentException, which no caller refuses a certificate on.
        byte[] der = Certificate(new X509Extension("1.3.6.1.4.1.99999.1", [0x05, 0x00], false));
        byte[] oid = [0x06, 0x09, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x86, 0x8D, 0x1F, 0x01];
        int at = der.AsSpan().IndexOf(oid);

        // 99999 is written 86 8D 1F; with 80 in front instead, the arc is no longer encoded in as few octets as it takes.
        der[at + 7] = 0x80;

        CryptographicException refused = Assert.Throws<CryptographicException>(() => DerCertificate.Load(der));

        Assert.IsType<ArgumentException>(refused.InnerException, exactMatch: false);
        Assert.Equal("The platform cannot read the certificate's extensions.", refused.Message);
    }

    [Fact]
    public void No_bytes_at_all_are_refused_as_an_argument()
    {
        Assert.Throws<ArgumentNullException>(() => DerCertificate.Load(null!));
    }

    private static byte[] Certificate(params X509Extension[] extensions)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateRequest request = new("CN=intranet.example.test", key, HashAlgorithmName.SHA256);

        foreach (X509Extension extension in extensions)
        {
            request.CertificateExtensions.Add(extension);
        }

        using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));

        return certificate.RawData;
    }

    /// <summary>The contents octets of a DER TLV: what follows its tag and length.</summary>
    private static byte[] ContentsOf(byte[] der)
    {
        AsnDecoder.ReadEncodedValue(der, AsnEncodingRules.DER, out int contentsOffset, out int contentsLength, out _);

        return der.AsSpan(contentsOffset, contentsLength).ToArray();
    }
}
