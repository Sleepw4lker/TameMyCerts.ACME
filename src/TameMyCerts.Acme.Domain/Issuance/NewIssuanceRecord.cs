using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Renewal;

namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>
/// The Issuance Record of a certificate the Certification Authority has just issued and that
/// verified against its Order (ADR 0014), with what is stored together with it: the chain as
/// delivered, cached for a while (ADR 0022), and the Chain Certificates that chain names.
/// </summary>
/// <param name="Record">The Issuance Record, not yet stored.</param>
/// <param name="CachedChain">The chain as delivered, cached beside the record.</param>
/// <param name="ChainCertificates">The Chain Certificates the Certification Authority returned above the certificate, in the order delivered.</param>
/// <param name="TemplateRevisionDiffers">
/// Whether the certificate states a Template Revision other than the one discovery holds, which
/// the record then keeps instead.
/// </param>
public sealed record NewIssuanceRecord(
    IssuanceRecord Record,
    CachedChain CachedChain,
    IReadOnlyList<ChainCertificate> ChainCertificates,
    bool TemplateRevisionDiffers)
{
    /// <summary>
    /// The Issuance Record of <paramref name="issued"/>, issued for <paramref name="order"/> from
    /// <paramref name="template"/> by the Certification Authority the Order's intent names.
    /// </summary>
    /// <param name="order">The Order the certificate was issued for.</param>
    /// <param name="template">The Certificate Template it was submitted under, as discovery holds it.</param>
    /// <param name="issued">The certificate the Certification Authority returned, with its chain.</param>
    /// <param name="request">The CSR it was issued for.</param>
    /// <param name="configurationString">The configuration string of the Certification Authority that issued it.</param>
    /// <param name="requestId">The Certification Authority's request identifier.</param>
    /// <param name="issuedAt">The moment of issuance as the ACME Server records it.</param>
    /// <param name="chainCacheLifetime">How long the chain stays cached from <paramref name="issuedAt"/>.</param>
    public static NewIssuanceRecord For(
        Order order,
        CertificateTemplate template,
        IssuedCertificate issued,
        CertificateSigningRequest request,
        string configurationString,
        int requestId,
        DateTime issuedAt,
        TimeSpan chainCacheLifetime)
    {
        // The revision the Certification Authority actually issued from, as autoenrollment reads it,
        // not discovery's belief: the two differ while a template change is still reaching one of
        // them, and a record of the newer revision would never be advised again (ADR 0012).
        int? issuedRevision = issued.TemplateRevisionOf(template.Oid);

        IssuanceRecord record = new()
        {
            Id = OpaqueIdentifier.New(),
            OrderId = order.Id,
            AccountId = order.AccountId,
            Identifiers = Identifier.Join(order.Identifiers),
            IdentifierSetHash = Identifier.SetHash(order.Identifiers),
            CertificationAuthorityName = order.CertificationAuthorityName!,
            CertificateTemplateName = template.Name,
            CertificateTemplateOid = template.Oid,
            TemplateRevision = issuedRevision ?? template.MajorRevision,
            TemplateOverlapPeriod = template.RenewalPeriod,
            RenewalWindowOpensAtUtc = RenewalWindow.ScheduledStart(issuedAt, issued.NotAfterUtc, template.RenewalPeriod),
            KeyAlgorithmOid = request.Key.AlgorithmOid,
            RsaKeySize = request.Key.RsaKeySize,
            RequestedExtendedKeyUsages = IssuanceRecord.JoinExtendedKeyUsages(request.RequestedExtendedKeyUsages),
            ProfileNamed = order.ProfileNamed,
            ConfigurationString = configurationString,
            RequestId = requestId,
            SerialNumber = issued.SerialNumber,
            IssuerKeyIdentifier = issued.IssuerKeyIdentifier,
            CertificateThumbprint = issued.Thumbprint,
            CsrHash = request.Hash,
            IssuedAtUtc = issuedAt,
            NotAfterUtc = issued.NotAfterUtc,
        };

        IReadOnlyList<ChainCertificate> chain = issued.ChainCertificates;

        return new NewIssuanceRecord(
            record,
            CachedChain.Of(record, issued.Certificate.RawData, chain, chainCacheLifetime),
            chain,
            issuedRevision is int stated && stated != template.MajorRevision);
    }
}
