using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Domain.Tests.Issuance;

/// <summary>
/// A cached chain (ADR 0022): the certificate as DER and the Chain Certificates above it by
/// thumbprint, in the order delivered, rebuilt into the PEM chain the client was given at issuance.
/// </summary>
public sealed class CachedChainTests : IDisposable
{
    private static readonly DateTime s_issuedAt = new(2026, 3, 1, 12, 0, 0, DateTimeKind.Utc);

    private readonly TestPki _pki = new();
    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public void Dispose()
    {
        _pki.Dispose();
        _key.Dispose();
    }

    private static IssuanceRecord Record() => new()
    {
        Id = "record",
        OrderId = "order",
        AccountId = "account",
        Identifiers = "dns:www.example.test",
        IdentifierSetHash = "hash",
        CertificationAuthorityName = "CONTOSO-ISSUING-CA",
        CertificateTemplateName = "AcmeWebServer",
        CertificateTemplateOid = "1.3.6.1.4.1.311.21.8.1000.1",
        TemplateRevision = 1,
        TemplateOverlapPeriod = TimeSpan.FromDays(42),
        RenewalWindowOpensAtUtc = s_issuedAt.AddYears(1).AddDays(-42),
        KeyAlgorithmOid = "1.2.840.10045.2.1 on curve 1.2.840.10045.3.1.7",
        RsaKeySize = 0,
        RequestedExtendedKeyUsages = "",
        ProfileNamed = false,
        ConfigurationString = "ca.example.test\\CONTOSO-ISSUING-CA",
        RequestId = 4711,
        SerialNumber = "1A",
        CertificateThumbprint = "thumbprint",
        CsrHash = "csr",
        IssuedAtUtc = s_issuedAt,
        NotAfterUtc = s_issuedAt.AddYears(1),
    };

    private static string Pem(X509Certificate2 certificate) => PemEncoding.WriteString("CERTIFICATE", certificate.RawData);

    private X509Certificate2 Leaf(X509Certificate2 issuer) =>
        TestPki.Issue(issuer, new PublicKey(_key), ["www.example.test"]);

    [Fact]
    public void The_cache_holds_the_certificate_and_the_thumbprints_of_its_Chain_Certificates_in_the_order_delivered()
    {
        using X509Certificate2 leaf = Leaf(_pki.Issuing);
        using var issued = IssuedCertificate.Load(leaf.RawData, [_pki.Root.RawData, leaf.RawData, _pki.Issuing.RawData]);

        var cachedChain = CachedChain.Of(Record(), issued.Certificate.RawData, issued.ChainCertificates, TimeSpan.FromDays(7));

        Assert.Equal("record", cachedChain.IssuanceRecordId);
        Assert.Equal(leaf.RawData, cachedChain.Certificate);
        Assert.Equal(SHA256.HashData(_pki.Issuing.RawData), cachedChain.ChainCertificateThumbprints);
        Assert.Equal([SHA256.HashData(_pki.Issuing.RawData)], cachedChain.ChainCertificateThumbprintList());
        Assert.Equal(s_issuedAt.AddDays(7), cachedChain.CachedUntilUtc);
        Assert.Equal(issued.PemChain, cachedChain.PemChain(issued.ChainCertificates));
    }

    [Fact]
    public void No_Issuance_Record_is_a_programming_error_refused_by_name()
    {
        Assert.Throws<ArgumentNullException>("record", () => CachedChain.Of(null!, [0x30, 0x00], [], TimeSpan.FromDays(7)));
    }

    [Fact]
    public void The_chain_is_rebuilt_in_the_order_the_record_holds_whatever_order_the_Chain_Certificates_are_found_in()
    {
        var first = ChainCertificate.Of(_pki.Issuing.RawData);
        var second = ChainCertificate.Of(_pki.Root.RawData);
        var cachedChain = CachedChain.Of(Record(), [0x30, 0x00], [first, second], TimeSpan.FromDays(7));

        string? chain = cachedChain.PemChain([second, first]);

        Assert.Equal(
            PemEncoding.WriteString("CERTIFICATE", [0x30, 0x00]) + "\n" + Pem(_pki.Issuing) + "\n" + Pem(_pki.Root) + "\n",
            chain);
    }

    [Fact]
    public void A_certificate_a_root_issued_directly_caches_the_root_as_its_Chain_Certificate_and_is_delivered_with_it()
    {
        using X509Certificate2 leaf = Leaf(_pki.Root);
        using var issued = IssuedCertificate.Load(leaf.RawData, [leaf.RawData, _pki.Root.RawData]);

        var cachedChain = CachedChain.Of(Record(), issued.Certificate.RawData, issued.ChainCertificates, TimeSpan.FromDays(7));

        Assert.Equal(SHA256.HashData(_pki.Root.RawData), cachedChain.ChainCertificateThumbprints);
        Assert.Equal([SHA256.HashData(_pki.Root.RawData)], cachedChain.ChainCertificateThumbprintList());
        Assert.Equal(Pem(leaf) + "\n" + Pem(_pki.Root) + "\n", cachedChain.PemChain(issued.ChainCertificates));
    }

    [Fact]
    public void A_Chain_Certificate_that_is_not_found_leaves_no_chain_to_deliver_from_the_cache()
    {
        // Only a database someone edited loses one; the Certification Authority is asked instead.
        var cachedChain = CachedChain.Of(Record(), [0x30, 0x00], [ChainCertificate.Of(_pki.Issuing.RawData)], TimeSpan.FromDays(7));

        Assert.Null(cachedChain.PemChain([]));
        Assert.Null(cachedChain.PemChain([ChainCertificate.Of(_pki.Root.RawData)]));
    }

    [Fact]
    public void A_Chain_Certificate_is_keyed_by_the_SHA_256_of_its_bytes()
    {
        var chainCertificate = ChainCertificate.Of(_pki.Issuing.RawData);

        Assert.Equal(SHA256.HashData(_pki.Issuing.RawData), chainCertificate.Thumbprint);
        Assert.Equal(32, ChainCertificate.ThumbprintLength);
        Assert.Equal(_pki.Issuing.RawData, chainCertificate.Certificate);
    }
}
