namespace TameMyCerts.Acme.Domain.Directory;

/// <summary>
/// A Certificate Template as discovery holds it, together with the facts that decide whether it is
/// <see cref="Servability">Servable</see> and which CSRs it is chosen for.
/// </summary>
/// <remarks>
/// One template is one Active Directory object however many Certification Authorities publish it,
/// so every fact here is a fact about the template and the same on every Published Template it
/// backs. The extended key usages are read for selection only — a client that asks for one is
/// matched to a template that offers it — and never to judge whether the certificate is a good
/// idea (ADR 0003).
/// </remarks>
/// <param name="Name">
/// The <c>cn</c> of the <c>pKICertificateTemplate</c> object, which names the Profile and is what
/// a submission names. Never the <c>displayName</c>. An administrator can change it, so it
/// identifies nothing beyond the view it was read in.
/// </param>
/// <param name="Oid">
/// The <c>msPKI-Cert-Template-OID</c> attribute, which identifies the Certificate Template for as
/// long as the object exists (ADR 0063; a duplicate is a different template): what Orders and Issuance Records
/// remember it by. Never empty: discovery skips a template whose directory object holds none, or
/// one that is not an object identifier (ADR 0115), so no such template reaches the domain, and
/// building one with an empty or white-space OID throws <see cref="ArgumentException"/>.
/// </param>
/// <param name="DisplayName">The <c>displayName</c>, which describes the Profile to a client's user and addresses nothing.</param>
/// <param name="EnrollPermitted">Whether the Enrollment Identity holds Enroll on the template.</param>
/// <param name="IsOfflineTemplate">Whether the template lets the requester determine subject and SANs.</param>
/// <param name="RequiresManagerApproval">Whether the template produces Pending Requests.</param>
/// <param name="MajorRevision">
/// The Template Revision: the <c>revision</c> attribute, which ADCS increments to say that
/// certificates issued from earlier versions should be replaced (ADR 0012). Recorded on every
/// Issuance Record.
/// </param>
/// <param name="OverlapPeriod">
/// The <c>pKIOverlapPeriod</c> attribute, which is the Renewal Period: how long before expiry
/// autoenrollment renews a certificate from this template, and so when the Renewal Window opens
/// (ADR 0012). Null when the directory holds no usable value, which is not the same as a Renewal
/// Period of zero; <see cref="RenewalPeriod"/> is the value the Renewal Window uses.
/// </param>
/// <param name="SchemaVersion">
/// The <c>msPKI-Template-Schema-Version</c> attribute, and 1 when the directory holds none. Only
/// version 3 and later state their key algorithm the way this ACME Server reads it (ADR 0052).
/// </param>
/// <param name="UsesLegacyProvider">
/// Whether the template asks for a legacy cryptographic service provider, which puts its key
/// algorithm in a provider list this ACME Server does not read.
/// </param>
/// <param name="IsCertificationAuthorityTemplate">
/// Whether the template issues CA certificates: the <c>CT_FLAG_IS_CA</c> or
/// <c>CT_FLAG_IS_CROSS_CA</c> bit of <c>flags</c>. Never served, whatever else it says.
/// </param>
/// <param name="ExtendedKeyUsages">
/// The <c>pKIExtendedKeyUsage</c> attribute: the extended key usages the issued certificate
/// carries. A template with none would issue certificates good for anything, which is what a CA
/// template looks like, so an empty list is not served.
/// </param>
/// <param name="Key">The key the template issues for, which a CSR's key is matched against.</param>
/// <param name="RequestAgentSignature">
/// What the template's issuance requirements demand of a signature, and which Request Agent
/// Certificate can meet it (ADR 0042).
/// </param>
/// <param name="SupersededTemplates">
/// The <c>msPKI-Supersede-Templates</c> attribute, resolved against the directory it was read
/// with: the <see cref="Oid"/> of every Certificate Template this one names as replaced (ADR 0063).
/// They are Superseded Templates only while this one is Servable (ADR 0062).
/// </param>
/// <param name="ValidityPeriod">
/// The <c>pKIExpirationPeriod</c> attribute: the validity period the template asks for, which the
/// Certification Authority's own <c>ValidityPeriod</c> setting can shorten. Null when the directory
/// holds no usable value. It is shown on the Profile page, and the Readiness Report compares it with
/// the Certification Authority's own expiry; it decides nothing.
/// </param>
public sealed record CertificateTemplate(
    string Name,
    string Oid,
    string DisplayName,
    bool EnrollPermitted,
    bool IsOfflineTemplate,
    bool RequiresManagerApproval,
    int MajorRevision,
    TimeSpan? OverlapPeriod,
    int SchemaVersion,
    bool UsesLegacyProvider,
    bool IsCertificationAuthorityTemplate,
    IReadOnlySet<string> ExtendedKeyUsages,
    TemplateKeyRequirement Key,
    RequestAgentSignatureRequirement RequestAgentSignature,
    IReadOnlySet<string> SupersededTemplates,
    TimeSpan? ValidityPeriod = null)
{
    /// <summary>
    /// The <c>msPKI-Cert-Template-OID</c> attribute, never empty: a template without one is a
    /// corrupted directory object that discovery skips, so one here is a programming error.
    /// </summary>
    public string Oid
    {
        get;
        init => field = Required(value);
    } = Required(Oid);

    /// <summary>
    /// The longest <see cref="Oid"/> the ACME Server remembers. An OID Active Directory assigns is
    /// the forest's base OID and two more arcs, some 60 to 80 characters; a longer value is taken
    /// for no OID at all rather than cut short.
    /// </summary>
    public const int MaximumOidLength = 128;

    /// <summary>
    /// Whether another Certificate Template in the directory carries the same <see cref="Oid"/>,
    /// which an import of a copied object can leave behind. Neither can then be told apart in an
    /// Issuance Record, so neither is Servable.
    /// </summary>
    public bool OidShared { get; init; }

    /// <summary>
    /// Whether the Enrollment Identity may hold Autoenroll on the template: the template is then
    /// meant for the certificates of the identity the ACME Server runs as, its own HTTPS certificate
    /// among them, and is not Servable (ADR 0123). True wherever the access check cannot tell.
    /// </summary>
    public bool AutoenrollPermitted { get; init; }

    /// <summary>
    /// Whether the template renews from the names of the certificate it renews: the
    /// <c>CT_FLAG_OLD_CERT_SUPPLIES_SUBJECT_AND_ALT_NAME</c> bit of
    /// <c>msPKI-Certificate-Name-Flag</c>, the console's <i>Use subject information from existing
    /// certificates for autoenrollment renewal requests</i>. Such a template is meant for
    /// autoenrollment, never for ACME, and is not Servable (ADR 0123).
    /// </summary>
    public bool ExistingCertificateSuppliesSubject { get; init; }

    /// <summary>
    /// The Renewal Period the Renewal Window and the Issuance Record work with: the template's
    /// value, or zero when it has none usable, in which case the Renewal Window is the last six
    /// hours before expiry.
    /// </summary>
    public TimeSpan RenewalPeriod => OverlapPeriod ?? TimeSpan.Zero;

    /// <summary>
    /// Whether the template can be told apart from every other: no other template carries the same
    /// <see cref="Oid"/>. Only such a template is remembered, looked up or superseded by its OID.
    /// </summary>
    public bool IsIdentifiable => !OidShared;

    /// <summary>
    /// Whether this template names the one with <paramref name="certificateTemplateOid"/> in its
    /// Superseded Templates list. A template naming itself replaces nothing.
    /// </summary>
    public bool Supersedes(string certificateTemplateOid) =>
        !string.Equals(Oid, certificateTemplateOid, StringComparison.Ordinal)
        && SupersededTemplates.Contains(certificateTemplateOid);

    private static string Required(string oid)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(oid, nameof(Oid));
        return oid;
    }
}
