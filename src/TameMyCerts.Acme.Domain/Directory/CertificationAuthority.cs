namespace TameMyCerts.Acme.Domain.Directory;

/// <summary>
/// A Certification Authority and the Certificate Templates it offers.
/// </summary>
/// <param name="Name">The <c>cn</c> of the <c>pKIEnrollmentService</c> object.</param>
/// <param name="EnrollPermitted">
/// Whether the directory says the Certification Authority lets the Enrollment Identity request
/// certificates at all: Enroll on the <c>pKIEnrollmentService</c> object, "Request Certificates" in
/// the CA's console, which the CA writes to the directory whenever its security changes (ADR 0061).
/// False makes every Published Template of this Certification Authority not Servable, whatever the
/// template says.
/// </param>
/// <param name="CertificateTemplates">The templates the directory says this Certification Authority offers.</param>
public sealed record CertificationAuthority(
    string Name,
    bool EnrollPermitted,
    IReadOnlyList<CertificateTemplate> CertificateTemplates)
{
    private static readonly IReadOnlySet<string> s_none = new HashSet<string>(StringComparer.Ordinal);

    /// <summary>
    /// Whether the Certification Authority itself Refused the Enrollment Identity when last probed
    /// or submitted to. Judged together with <see cref="EnrollPermitted"/>: both must grant, and
    /// neither overrides the other (ADR 0061).
    /// </summary>
    public bool Refused { get; init; }

    /// <summary>
    /// The OIDs of the Certificate Templates the directory lists for this Certification Authority
    /// that it did not name as loaded when last probed: not published here, whatever the directory
    /// says (ADR 0061, ADR 0063). Empty when it has not said.
    /// </summary>
    public IReadOnlySet<string> TemplatesNotLoaded { get; init; } = s_none;

    /// <summary>
    /// Whether the Certification Authority's own certificate is self-signed, which makes it a root
    /// issuing directly: a single-tier PKI, which is supported, but discouraged because the root's key is
    /// online and the issuing CA cannot be revoked without replacing the root (ADR 0078). A warning on the
    /// Readiness Report and nothing more: it changes no Published Template's servability.
    /// </summary>
    public bool IsRoot { get; init; }

    /// <summary>
    /// When the Certification Authority's own current certificate expires, or null when the
    /// directory holds none that can be read. AD CS issues no certificate past it, so a template
    /// whose validity reaches beyond it yields certificates shorter than the template says, and
    /// the Readiness Report warns about it (ADR 0012).
    /// </summary>
    public DateTime? CertificateNotAfterUtc { get; init; }

    /// <summary>Whether both the directory and the Certification Authority itself let the Enrollment Identity request certificates.</summary>
    public bool GrantsEnroll => EnrollPermitted && !Refused;
}
