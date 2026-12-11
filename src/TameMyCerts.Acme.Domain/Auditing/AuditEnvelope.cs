namespace TameMyCerts.Acme.Domain.Auditing;

/// <summary>
/// What every Audit Event carries before anything specific to it: who asked, through which
/// Published Template, in the course of which request or background run.
/// </summary>
/// <param name="CorrelationId">
/// The request's identifier, or the background work item's — what ties the event to the
/// Diagnostic Log lines written alongside it.
/// </param>
/// <param name="CertificationAuthority">The Certification Authority the event concerns; empty when it concerns none.</param>
/// <param name="CertificateTemplate">The <c>cn</c> of the Certificate Template the event concerns; empty when it concerns none.</param>
/// <param name="CertificateTemplateOid">
/// The <c>msPKI-Cert-Template-OID</c> of that Certificate Template, which identifies it
/// (ADR 0063); empty when the event concerns none, or the template carries none.
/// </param>
/// <param name="AccountThumbprint">
/// The RFC 7638 thumbprint of the Account key: ACME has no identity beyond a key, so this is
/// who. Empty when no Account was involved.
/// </param>
/// <param name="AccountId">
/// The opaque identifier of that Account, as in its URL: what an Account stays under across key
/// rollovers and what a key registered again after a deletion does not inherit. Filled wherever
/// <paramref name="AccountThumbprint"/> is, with the same Account; empty when no Account was involved.
/// </param>
public sealed record AuditEnvelope(
    string CorrelationId,
    string CertificationAuthority,
    string CertificateTemplate,
    string CertificateTemplateOid,
    string AccountThumbprint,
    string AccountId)
{
    /// <summary>An envelope for an event of the ACME Server itself: no Published Template, no Account.</summary>
    public static AuditEnvelope ForService(string correlationId) =>
        new(correlationId, string.Empty, string.Empty, string.Empty, string.Empty, string.Empty);

    /// <summary>An envelope for an event about a Certification Authority itself: no Certificate Template, no Account.</summary>
    public static AuditEnvelope ForCertificationAuthority(string correlationId, string certificationAuthority) =>
        new(correlationId, certificationAuthority, string.Empty, string.Empty, string.Empty, string.Empty);

    /// <summary>An envelope for an event about a Published Template with no Account involved.</summary>
    public static AuditEnvelope ForPublishedTemplate(
        string correlationId,
        string certificationAuthority,
        string certificateTemplate,
        string certificateTemplateOid) =>
        new(correlationId, certificationAuthority, certificateTemplate, certificateTemplateOid, string.Empty, string.Empty);

    /// <summary>An envelope for an event about an Account with no Published Template involved.</summary>
    public static AuditEnvelope ForAccount(string correlationId, string accountThumbprint, string accountId) =>
        new(correlationId, string.Empty, string.Empty, string.Empty, accountThumbprint, accountId);
}
