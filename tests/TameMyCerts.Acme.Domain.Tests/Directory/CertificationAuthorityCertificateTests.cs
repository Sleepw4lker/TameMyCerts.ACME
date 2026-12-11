using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TameMyCerts.Acme.Domain.Directory;

namespace TameMyCerts.Acme.Domain.Tests.Directory;

/// <summary>
/// Whether a Certification Authority's own certificate is a root, which makes the PKI single-tier
/// (ADR 0078), and when it expires, which caps every certificate it issues (ADR 0012).
/// </summary>
public sealed class CertificationAuthorityCertificateTests
{
    private static readonly DateTimeOffset s_start = new(2025, 1, 1, 0, 0, 0, TimeSpan.Zero);

    [Fact]
    public void A_certificate_that_signed_itself_is_self_signed()
    {
        using var key = RSA.Create(2048);

        Assert.True(CertificationAuthorityCertificate.IsSelfSigned([SelfSigned("CN=Root", key, s_start)]));
    }

    [Fact]
    public void An_expired_root_is_still_self_signed()
    {
        using var key = RSA.Create(2048);
        byte[] expired = SelfSigned("CN=Root", key, new DateTimeOffset(2001, 1, 1, 0, 0, 0, TimeSpan.Zero));

        Assert.True(CertificationAuthorityCertificate.IsSelfSigned([expired]));
    }

    [Fact]
    public void A_certificate_issued_by_another_authority_is_not_self_signed()
    {
        using var rootKey = RSA.Create(2048);
        using var key = RSA.Create(2048);

        Assert.False(CertificationAuthorityCertificate.IsSelfSigned([Issued("CN=Issuing", "CN=Root", key, rootKey, s_start)]));
    }

    [Fact]
    public void A_certificate_that_bears_its_own_name_as_issuer_but_was_signed_by_another_key_is_not_self_signed()
    {
        using var otherKey = RSA.Create(2048);
        using var key = RSA.Create(2048);

        Assert.False(CertificationAuthorityCertificate.IsSelfSigned([Issued("CN=Root", "CN=Root", key, otherKey, s_start)]));
    }

    [Fact]
    public void A_self_signed_certificate_whose_signature_was_altered_is_not_self_signed()
    {
        using var key = RSA.Create(2048);
        byte[] encoded = SelfSigned("CN=Root", key, s_start);
        encoded[^1] ^= 0xFF;

        Assert.False(CertificationAuthorityCertificate.IsSelfSigned([encoded]));
    }

    [Fact]
    public void The_certificate_that_became_valid_last_is_the_one_judged()
    {
        using var rootKey = RSA.Create(2048);
        using var key = RSA.Create(2048);
        byte[] root = SelfSigned("CN=Root", rootKey, s_start.AddYears(1));
        byte[] subordinate = Issued("CN=Issuing", "CN=Root", key, rootKey, s_start);

        Assert.True(CertificationAuthorityCertificate.IsSelfSigned([subordinate, root]));
        Assert.True(CertificationAuthorityCertificate.IsSelfSigned([root, subordinate]));
        Assert.False(CertificationAuthorityCertificate.IsSelfSigned([Reissued(root, s_start.AddYears(2), key, rootKey), root]));
    }

    [Fact]
    public void No_certificate_to_judge_is_refused_as_an_argument()
    {
        Assert.Throws<ArgumentNullException>("certificate", () => CertificationAuthorityCertificate.IsSelfSigned((X509Certificate2)null!));
    }

    [Fact]
    public void A_certification_authority_with_no_certificate_is_not_judged_a_root()
    {
        Assert.False(CertificationAuthorityCertificate.IsSelfSigned([]));
    }

    [Fact]
    public void A_certificate_that_cannot_be_read_is_not_judged_a_root()
    {
        Assert.False(CertificationAuthorityCertificate.IsSelfSigned([[1, 2, 3]]));
    }

    [Fact]
    public void The_expiry_is_that_of_the_certificate_that_became_valid_last()
    {
        // After a renewal the directory holds both; the Certification Authority issues under the new one.
        using var rootKey = RSA.Create(2048);
        using var key = RSA.Create(2048);
        byte[] first = Issued("CN=Issuing", "CN=Root", key, rootKey, s_start);
        byte[] renewed = Issued("CN=Issuing", "CN=Root", key, rootKey, s_start.AddYears(2));

        Assert.Equal(s_start.AddYears(7).UtcDateTime, CertificationAuthorityCertificate.ExpiryOf([renewed, first]));
        Assert.Equal(s_start.AddYears(7).UtcDateTime, CertificationAuthorityCertificate.ExpiryOf([first, renewed]));
    }

    [Fact]
    public void A_certification_authority_with_no_certificate_or_one_that_cannot_be_read_has_no_known_expiry()
    {
        Assert.Null(CertificationAuthorityCertificate.ExpiryOf([]));
        Assert.Null(CertificationAuthorityCertificate.ExpiryOf([[1, 2, 3]]));
    }

    [Fact]
    public void A_certificate_with_bytes_after_its_DER_cannot_be_read_and_is_not_judged()
    {
        // The platform would read the root out of it; the directory's value is that root and something else.
        using var key = RSA.Create(2048);
        byte[] root = SelfSigned("CN=Root", key, s_start);

        Assert.False(CertificationAuthorityCertificate.IsSelfSigned([[.. root, 0x00]]));
        Assert.Null(CertificationAuthorityCertificate.ExpiryOf([[.. root, .. root]]));
    }

    private static byte[] SelfSigned(string subject, RSA key, DateTimeOffset notBefore)
    {
        CertificateRequest request = new(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));

        using X509Certificate2 certificate = request.CreateSelfSigned(notBefore, notBefore.AddYears(10));

        return certificate.RawData;
    }

    private static byte[] Issued(string subject, string issuer, RSA key, RSA issuerKey, DateTimeOffset notBefore)
    {
        CertificateRequest request = new(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var generator = X509SignatureGenerator.CreateForRSA(issuerKey, RSASignaturePadding.Pkcs1);

        using X509Certificate2 certificate = request.Create(
            new X500DistinguishedName(issuer),
            generator,
            notBefore,
            notBefore.AddYears(5),
            [1, 2, 3, 4]);

        return certificate.RawData;
    }

    // A later certificate for the same subordinate, signed by the same root.
    private static byte[] Reissued(byte[] root, DateTimeOffset notBefore, RSA key, RSA rootKey)
    {
        using X509Certificate2 certificate = X509CertificateLoader.LoadCertificate(root);

        return Issued("CN=Issuing", certificate.Subject, key, rootKey, notBefore);
    }
}
