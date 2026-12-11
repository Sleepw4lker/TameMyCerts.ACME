using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Orders;

namespace TameMyCerts.Acme.Server.Issuance;

/// <summary>
/// The envelopes of the Audit Events a finalization writes, shared by <see cref="OrderFinalization"/>,
/// <see cref="RejectedCertificateRevocation"/> and <see cref="OrphanedSubmissionWorkUnit"/>.
/// </summary>
internal static class FinalizationAuditEnvelope
{
    /// <summary>The envelope of an event no Account caused, such as the ACME Server revoking a certificate: the Account fields stay empty, the Order's correlation, Certification Authority and Certificate Template remain.</summary>
    public static AuditEnvelope Of(CorrelationContext correlation, Order order) => new(
        correlation.Current,
        order.CertificationAuthorityName!,
        order.CertificateTemplateName!,
        order.CertificateTemplateOid!,
        string.Empty,
        string.Empty);

    /// <summary>Both are set by the time any event is written: the template before the intent, the Certification Authority with it.</summary>
    public static AuditEnvelope Of(CorrelationContext correlation, Order order, Account account) => new(
        correlation.Current,
        order.CertificationAuthorityName!,
        order.CertificateTemplateName!,
        order.CertificateTemplateOid!,
        account.Thumbprint,
        account.Id);
}
