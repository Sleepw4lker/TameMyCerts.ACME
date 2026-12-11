namespace TameMyCerts.Acme.Domain.Directory;

/// <summary>
/// One Certificate Template as published on one Certification Authority: the unit servability is
/// judged on and the thing a submission goes through.
/// </summary>
/// <remarks>
/// Nothing addresses a Published Template from outside: a client names a Profile, which is the
/// template, and the Certification Authority is chosen at submission among those that publish it
/// (ADR 0061). The Published Template is named here so that the Readiness Report can count them and the audit
/// trail can say which one became or ceased to be Servable.
/// </remarks>
/// <param name="CertificationAuthorityName">The Certification Authority's <c>cn</c>, spelled as the catalog holds it.</param>
/// <param name="CertificateTemplateName">The Certificate Template's <c>cn</c>, spelled as the catalog holds it.</param>
/// <param name="CertificateTemplateOid">The Certificate Template's <c>msPKI-Cert-Template-OID</c>; empty when it carries none.</param>
public sealed record PublishedTemplate(
    string CertificationAuthorityName,
    string CertificateTemplateName,
    string CertificateTemplateOid);
