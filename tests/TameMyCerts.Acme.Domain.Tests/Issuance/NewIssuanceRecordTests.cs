using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Renewal;
using TameMyCerts.Acme.Domain.Tests.Directory;
using TameMyCerts.Acme.Domain.Tests.Fakes;

namespace TameMyCerts.Acme.Domain.Tests.Issuance;

/// <summary>
/// The Issuance Record of a certificate just issued, built from its Order, the Certificate Template
/// it was submitted under, the CSR and the certificate itself, with its cached chain (ADR 0022) and
/// the Template Revision the certificate states (ADR 0012).
/// </summary>
public sealed class NewIssuanceRecordTests : IDisposable
{
    private const string ConfigurationString = "ca.example.test\\CONTOSO-ISSUING-CA";

    private static readonly DateTime s_issuedAt = new(2026, 3, 1, 12, 0, 0, DateTimeKind.Utc);

    private static readonly TimeSpan s_chainCacheLifetime = TimeSpan.FromDays(9);

    private readonly TestPki _pki = new();
    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public void Dispose()
    {
        _pki.Dispose();
        _key.Dispose();
    }

    private static Order Order(bool profileNamed = false) => new()
    {
        Id = "order-1",
        AccountId = "account-1",
        IdentifierSetHash = "hash",
        CreatedAtUtc = s_issuedAt.AddMinutes(-5),
        ExpiresAtUtc = s_issuedAt.AddDays(7),
        ProfileNamed = profileNamed,
        CertificationAuthorityName = "CONTOSO-ISSUING-CA",
        Authorizations =
        [
            Authorization("authorization-1", "www.example.test"),
            Authorization("authorization-2", "example.test"),
        ],
    };

    private static Authorization Authorization(string id, string name) => new()
    {
        Id = id,
        AccountId = "account-1",
        IdentifierType = IdentifierType.Dns,
        IdentifierValue = name,
        Status = AuthorizationStatus.Valid,
        CreatedAtUtc = s_issuedAt.AddMinutes(-5),
        ExpiresAtUtc = s_issuedAt.AddDays(30),
    };

    private CertificateSigningRequest Request() =>
        CertificateSigningRequest.Parse(
            TestPki.SigningRequestWithExtensionRequests(
                _key,
                [("2.5.29.37", EnhancedKeyUsage(TestTemplates.ClientAuthentication, TestTemplates.ServerAuthentication))]),
            new FakeKeyAlgorithmSupport()).Request!;

    private static byte[] EnhancedKeyUsage(params string[] usages)
    {
        OidCollection oids = [];

        foreach (string usage in usages)
        {
            oids.Add(new Oid(usage));
        }

        return new X509EnhancedKeyUsageExtension(oids, critical: false).RawData;
    }

    /// <summary>A certificate from the issuing CA, with a template information extension stating the revision when one is given.</summary>
    private IssuedCertificate Issued(CertificateTemplate template, long? statedRevision = null)
    {
        List<X509Extension> extensions = [];

        if (statedRevision is long revision)
        {
            AsnWriter writer = new(AsnEncodingRules.DER);

            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(template.Oid);
                writer.WriteInteger(revision);
            }

            extensions.Add(new X509Extension("1.3.6.1.4.1.311.21.7", writer.Encode(), false));
        }

        using X509Certificate2 leaf = TestPki.Issue(
            _pki.Issuing,
            new PublicKey(_key),
            ["www.example.test", "example.test"],
            authorityKeyIdentifier: X509AuthorityKeyIdentifierExtension.CreateFromCertificate(_pki.Issuing, includeKeyIdentifier: true, includeIssuerAndSerial: false),
            extensions: extensions);

        return IssuedCertificate.Load(leaf.RawData, [leaf.RawData, _pki.Issuing.RawData, _pki.Root.RawData]);
    }

    private static NewIssuanceRecord For(Order order, CertificateTemplate template, IssuedCertificate issued, CertificateSigningRequest request) =>
        NewIssuanceRecord.For(order, template, issued, request, ConfigurationString, 4711, s_issuedAt, s_chainCacheLifetime);

    [Fact]
    public void The_record_links_the_certificate_to_its_Order_Account_template_request_and_Certification_Authority()
    {
        Order order = Order(profileNamed: true);
        CertificateTemplate template = TestTemplates.Servable(revision: 7);
        using IssuedCertificate issued = Issued(template);
        CertificateSigningRequest request = Request();

        IssuanceRecord record = For(order, template, issued, request).Record;

        Assert.False(string.IsNullOrEmpty(record.Id));
        Assert.Equal("order-1", record.OrderId);
        Assert.Equal("account-1", record.AccountId);
        Assert.Equal(Identifier.Join(order.Identifiers), record.Identifiers);
        Assert.Equal(Identifier.SetHash(order.Identifiers), record.IdentifierSetHash);
        Assert.Equal("CONTOSO-ISSUING-CA", record.CertificationAuthorityName);
        Assert.Equal("AcmeWebServer", record.CertificateTemplateName);
        Assert.Equal(template.Oid, record.CertificateTemplateOid);
        Assert.Equal(TimeSpan.FromDays(42), record.TemplateOverlapPeriod);
        Assert.Equal(RenewalWindow.ScheduledStart(s_issuedAt, issued.NotAfterUtc, TimeSpan.FromDays(42)), record.RenewalWindowOpensAtUtc);
        Assert.Equal(request.Key.AlgorithmOid, record.KeyAlgorithmOid);
        Assert.Equal(0, record.RsaKeySize);
        Assert.Equal(IssuanceRecord.JoinExtendedKeyUsages([TestTemplates.ClientAuthentication, TestTemplates.ServerAuthentication]), record.RequestedExtendedKeyUsages);
        Assert.True(record.ProfileNamed);
        Assert.Equal(ConfigurationString, record.ConfigurationString);
        Assert.Equal(4711, record.RequestId);
        Assert.Equal(issued.SerialNumber, record.SerialNumber);
        Assert.Equal(_pki.IssuingKeyIdentifier, record.IssuerKeyIdentifier);
        Assert.Equal(issued.Thumbprint, record.CertificateThumbprint);
        Assert.Equal(request.Hash, record.CsrHash);
        Assert.Equal(s_issuedAt, record.IssuedAtUtc);
        Assert.Equal(issued.NotAfterUtc, record.NotAfterUtc);
        Assert.False(record.IsRevoked);
        Assert.False(record.IsReplaced);
    }

    [Fact]
    public void Each_record_gets_an_identifier_of_its_own()
    {
        CertificateTemplate template = TestTemplates.Servable();
        using IssuedCertificate issued = Issued(template);
        CertificateSigningRequest request = Request();

        string first = For(Order(), template, issued, request).Record.Id;
        string second = For(Order(), template, issued, request).Record.Id;

        Assert.NotEqual(first, second);
    }

    [Fact]
    public void A_record_for_an_Order_that_named_no_Profile_says_so()
    {
        CertificateTemplate template = TestTemplates.Servable();
        using IssuedCertificate issued = Issued(template);

        IssuanceRecord record = For(Order(profileNamed: false), template, issued, Request()).Record;

        Assert.False(record.ProfileNamed);
    }

    [Fact]
    public void A_certificate_that_states_no_Template_Revision_is_recorded_at_the_revision_discovery_holds()
    {
        CertificateTemplate template = TestTemplates.Servable(revision: 7);
        using IssuedCertificate issued = Issued(template);

        NewIssuanceRecord issuance = For(Order(), template, issued, Request());

        Assert.Equal(7, issuance.Record.TemplateRevision);
        Assert.False(issuance.TemplateRevisionDiffers);
    }

    [Fact]
    public void A_certificate_that_states_the_revision_discovery_holds_is_recorded_at_it()
    {
        CertificateTemplate template = TestTemplates.Servable(revision: 7);
        using IssuedCertificate issued = Issued(template, statedRevision: 7);

        NewIssuanceRecord issuance = For(Order(), template, issued, Request());

        Assert.Equal(7, issuance.Record.TemplateRevision);
        Assert.False(issuance.TemplateRevisionDiffers);
    }

    [Theory]
    [InlineData(6)]
    [InlineData(8)]
    public void A_certificate_that_states_another_revision_is_recorded_at_the_one_it_states_and_says_it_differs(int stated)
    {
        // The Certification Authority or discovery has not yet seen the template's latest change
        // (ADR 0012): the record keeps what the certificate was issued from.
        CertificateTemplate template = TestTemplates.Servable(revision: 7);
        using IssuedCertificate issued = Issued(template, statedRevision: stated);

        NewIssuanceRecord issuance = For(Order(), template, issued, Request());

        Assert.Equal(stated, issuance.Record.TemplateRevision);
        Assert.True(issuance.TemplateRevisionDiffers);
    }

    [Fact]
    public void The_chain_is_cached_for_the_record_from_issuance_with_the_Chain_Certificates_it_names()
    {
        CertificateTemplate template = TestTemplates.Servable();
        using IssuedCertificate issued = Issued(template);

        NewIssuanceRecord issuance = For(Order(), template, issued, Request());

        ChainCertificate chainCertificate = Assert.Single(issuance.ChainCertificates);
        Assert.Equal(_pki.Issuing.RawData, chainCertificate.Certificate);
        Assert.Equal(issuance.Record.Id, issuance.CachedChain.IssuanceRecordId);
        Assert.Equal(issued.Certificate.RawData, issuance.CachedChain.Certificate);
        Assert.Equal(chainCertificate.Thumbprint, issuance.CachedChain.ChainCertificateThumbprints);
        Assert.Equal(s_issuedAt + s_chainCacheLifetime, issuance.CachedChain.CachedUntilUtc);
    }
}
