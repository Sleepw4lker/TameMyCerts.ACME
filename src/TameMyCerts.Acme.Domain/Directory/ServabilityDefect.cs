namespace TameMyCerts.Acme.Domain.Directory;

/// <summary>
/// The reason a Certificate Template cannot be served. Exactly one is reported, chosen by the
/// precedence in <see cref="Servability"/>, so that an administrator is told what to fix.
/// </summary>
/// <remarks>
/// Each is a state an administrator reaches with the supported tools and can act on. A directory
/// value only a hand edit produces is no defect: discovery skips that template and logs it (ADR 0115).
/// </remarks>
public enum ServabilityDefect
{
    /// <summary>The Certification Authority that published the template is no longer in the catalog.</summary>
    CertificationAuthorityNotFound,

    /// <summary>The Certification Authority no longer publishes the Certificate Template.</summary>
    CertificateTemplateNotPublished,

    /// <summary>
    /// The Certification Authority does not let the Enrollment Identity request certificates at
    /// all: Enroll on the CA itself, "Request Certificates" in its console, which a CA in
    /// maintenance mode has had removed. Judged before anything about the template, since nothing
    /// about the template helps on this Certification Authority (ADR 0061).
    /// </summary>
    CertificationAuthorityEnrollPermissionMissing,

    /// <summary>
    /// The directory lists the Certificate Template on the Certification Authority, and the
    /// Certification Authority did not name it among those it has loaded when last probed: it has
    /// not picked the template up yet, and would refuse a submission for it (ADR 0061).
    /// </summary>
    CertificateTemplateNotLoadedByCertificationAuthority,

    /// <summary>
    /// The Certificate Template is of schema version 1 or 2, which state their key algorithm in a
    /// form this ACME Server does not read (ADR 0052). Nothing else about it is reported.
    /// </summary>
    TemplateSchemaVersionUnsupported,

    /// <summary>
    /// Another Certificate Template carries the same <c>msPKI-Cert-Template-OID</c>, which an import
    /// of a copied object can leave behind. Both are refused: an Issuance Record could not say
    /// which of the two its certificate came from (ADR 0063).
    /// </summary>
    CertificateTemplateOidShared,

    /// <summary>
    /// The Certificate Template asks for a legacy cryptographic service provider, so its key
    /// algorithm lives in a provider list rather than in the property this ACME Server reads.
    /// </summary>
    LegacyProviderTemplate,

    /// <summary>The Certificate Template issues CA certificates, which are never served.</summary>
    CertificationAuthorityTemplate,

    /// <summary>The Enrollment Identity does not hold Enroll on the Certificate Template.</summary>
    EnrollPermissionMissing,

    /// <summary>The Certificate Template is not an Offline Template.</summary>
    NotOfflineTemplate,

    /// <summary>
    /// The Enrollment Identity may hold Autoenroll on the Certificate Template, so the template is
    /// meant for the certificates of the identity the ACME Server runs as, such as its own HTTPS
    /// certificate, and never for ACME clients (ADR 0123).
    /// </summary>
    AutoenrollPermissionGranted,

    /// <summary>
    /// The Certificate Template renews from the subject and alternative names of the certificate it
    /// renews (<c>CT_FLAG_OLD_CERT_SUPPLIES_SUBJECT_AND_ALT_NAME</c>), which is meant for
    /// autoenrollment and never for ACME (ADR 0123).
    /// </summary>
    ExistingCertificateSuppliesSubject,

    /// <summary>The Certificate Template produces Pending Requests, which the ACME Server does not serve.</summary>
    RequiresManagerApproval,

    /// <summary>The Certificate Template names no extended key usage, which is how a CA template looks.</summary>
    NoExtendedKeyUsage,

    /// <summary>
    /// The Certificate Template names the Any Purpose extended key usage (<c>2.5.29.37.0</c>), so
    /// its certificates would be good for every purpose, client authentication included: ESC2 in
    /// "Certified Pre-Owned". Never served, and never matched specially.
    /// </summary>
    AnyExtendedKeyUsage,

    /// <summary>The Certificate Template states a key algorithm no CSR can carry, or one this ACME Server does not match.</summary>
    KeyAlgorithmUnsupported,

    /// <summary>The Certificate Template issues for a key algorithm this host cannot verify a signature for.</summary>
    KeyAlgorithmNotVerifiableOnHost,

    /// <summary>
    /// The Certificate Template demands more than one authorized signature. One Request Agent
    /// Signature is all a submission can carry.
    /// </summary>
    RequestAgentSignatureCountUnsupported,

    /// <summary>
    /// The Certificate Template demands a signature and the host holds no Request Agent Certificate
    /// that can provide it.
    /// </summary>
    RequestAgentCertificateUnavailable,

    /// <summary>
    /// The Certificate Template demands a signature whose certificate carries issuance policies, and
    /// no Request Agent Certificate the host holds carries every one of them, though one would
    /// otherwise have signed.
    /// </summary>
    RequestAgentIssuancePolicyNotCarried,
}
