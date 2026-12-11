namespace TameMyCerts.Acme.DirectoryServices.Ports;

/// <summary>
/// A <c>pKICertificateTemplate</c> object, carrying the attributes servability and template
/// selection are decided from.
/// </summary>
/// <remarks>
/// The extended key usages are here for selection, never for judgement: a client that asks for one
/// in its CSR is matched to a template that offers it, and whether the resulting certificate is a
/// good idea stays the Certification Authority's business (ADR 0003). The signature requirements
/// are not a judgement either: they say what a submission must carry to be accepted at all (ADR
/// 0042). Application Policies (<c>msPKI-Certificate-Application-Policy</c>) are not read: the
/// concept is Microsoft's own and the EKU extension is what every consumer of the certificate
/// evaluates.
/// </remarks>
/// <param name="CommonName">The object's <c>cn</c>, which names the Certificate Template and its Profile. Never its <c>displayName</c>.</param>
/// <param name="Oid">
/// The <c>msPKI-Cert-Template-OID</c> attribute as the directory holds it, unchecked: what
/// identifies the Certificate Template (ADR 0063). Empty when the directory
/// returned none.
/// </param>
/// <param name="DisplayName">The <c>displayName</c>, which describes the Profile and addresses nothing. Empty when the directory returned none.</param>
/// <param name="Flags">The <c>flags</c> attribute, which carries the CA template bits.</param>
/// <param name="CertificateNameFlags">The <c>msPKI-Certificate-Name-Flag</c> attribute.</param>
/// <param name="EnrollmentFlags">The <c>msPKI-Enrollment-Flag</c> attribute.</param>
/// <param name="Revision">The <c>revision</c> attribute: the Template Revision, which is the major version.</param>
/// <param name="OverlapPeriod">
/// The <c>pKIOverlapPeriod</c> attribute in its binary <c>PKI_PERIOD</c> form, or null when the
/// directory returned none. When autoenrollment renews, and so when the Renewal Window opens.
/// </param>
/// <param name="SecurityDescriptor">
/// The <c>nTSecurityDescriptor</c> attribute in binary form, read with the SD flags control
/// attached (ADR 0017), or null when the directory returned none.
/// </param>
/// <param name="SchemaVersion">
/// The <c>msPKI-Template-Schema-Version</c> attribute, and zero when the directory returned none,
/// which is what a version 1 template looks like from here.
/// </param>
/// <param name="RequestAgentSignatureCount">
/// The <c>msPKI-RA-Signature</c> attribute: how many authorized signatures the issuance
/// requirements demand, and zero when the directory returned none.
/// </param>
/// <param name="PrivateKeyFlags">
/// The <c>msPKI-Private-Key-Flag</c> attribute, which carries the legacy provider bit. That bit
/// decides which of the two syntaxes <paramref name="RequestAgentApplicationPolicies"/> is written
/// in on a version 4 template, and marks a template whose key algorithm this ACME Server cannot read.
/// </param>
/// <param name="RequestAgentApplicationPolicies">
/// The raw values of the <c>msPKI-RA-Application-Policies</c> attribute, unparsed, because its
/// syntax depends on the schema version. On version 3 and later it is a property set that also
/// carries the key algorithm. Empty when the directory returned none.
/// </param>
/// <param name="RequestAgentIssuancePolicies">
/// The <c>msPKI-RA-Policies</c> attribute (MS-CRTD 2.22): the issuance policies, as certificate
/// policy identifiers, a certificate signing a request for this template must carry. A plain list in
/// every schema version. Empty when the directory returned none, which is what a template demanding
/// no issuance policy looks like.
/// </param>
/// <param name="ExtendedKeyUsages">
/// The <c>pKIExtendedKeyUsage</c> attribute: the object identifiers the issued certificate's
/// extended key usage extension carries. Empty when the directory returned none.
/// </param>
/// <param name="MinimumKeySize">
/// The <c>msPKI-Minimal-Key-Size</c> attribute, in bits, and zero when the directory returned none.
/// </param>
/// <param name="SupersededTemplates">
/// The <c>msPKI-Supersede-Templates</c> attribute: the <c>cn</c> of every Certificate Template this one
/// replaces, as the Superseded Templates tab writes them. Empty when the directory returned none.
/// </param>
/// <param name="ExpirationPeriod">
/// The <c>pKIExpirationPeriod</c> attribute in its binary <c>PKI_PERIOD</c> form, or null when the
/// directory returned none: the validity period the template asks for.
/// </param>
public sealed record CertificateTemplateEntry(
    string CommonName,
    string Oid,
    string DisplayName,
    int Flags,
    int CertificateNameFlags,
    int EnrollmentFlags,
    int Revision,
    byte[]? OverlapPeriod,
    byte[]? SecurityDescriptor,
    int SchemaVersion,
    int RequestAgentSignatureCount,
    int PrivateKeyFlags,
    IReadOnlyList<string> RequestAgentApplicationPolicies,
    IReadOnlyList<string> RequestAgentIssuancePolicies,
    IReadOnlyList<string> ExtendedKeyUsages,
    int MinimumKeySize,
    IReadOnlyList<string> SupersededTemplates,
    byte[]? ExpirationPeriod = null);
