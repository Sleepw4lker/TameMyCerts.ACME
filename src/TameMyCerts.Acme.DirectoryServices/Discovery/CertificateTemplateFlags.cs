namespace TameMyCerts.Acme.DirectoryServices.Discovery;

/// <summary>The bits of the Certificate Template flag attributes that servability is decided from.</summary>
internal static class CertificateTemplateFlags
{
    /// <summary>
    /// <c>CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT</c> in <c>msPKI-Certificate-Name-Flag</c>: the template
    /// is an Offline Template.
    /// </summary>
    public const int EnrolleeSuppliesSubject = 0x00000001;

    /// <summary>
    /// <c>CT_FLAG_OLD_CERT_SUPPLIES_SUBJECT_AND_ALT_NAME</c> in <c>msPKI-Certificate-Name-Flag</c>
    /// ([MS-CRTD] 2.28): a renewal request takes its subject and alternative names from the
    /// certificate it renews, which is how autoenrollment renews a template's certificates, and
    /// never ACME (ADR 0123).
    /// </summary>
    public const int OldCertificateSuppliesSubjectAndAltName = 0x00000008;

    /// <summary>
    /// <c>CT_FLAG_PEND_ALL_REQUESTS</c> in <c>msPKI-Enrollment-Flag</c>: the template requires
    /// manager approval and so produces Pending Requests (ADR 0011).
    /// </summary>
    public const int PendAllRequests = 0x00000002;

    /// <summary>
    /// <c>CT_FLAG_USE_LEGACY_PROVIDER</c> in <c>msPKI-Private-Key-Flag</c>: the template asks for a
    /// legacy cryptographic service provider, which decides the syntax of
    /// <c>msPKI-RA-Application-Policies</c> on a version 4 template and puts the key algorithm in
    /// a provider list this ACME Server does not read.
    /// </summary>
    public const int UseLegacyProvider = 0x00000100;

    /// <summary><c>CT_FLAG_IS_CA</c> in <c>flags</c> ([MS-CRTD] 2.4): the template issues CA certificates.</summary>
    public const int IsCertificationAuthority = 0x00000080;

    /// <summary><c>CT_FLAG_IS_CROSS_CA</c> in <c>flags</c> ([MS-CRTD] 2.4): the template issues cross-certification CA certificates.</summary>
    public const int IsCrossCertificationAuthority = 0x00000800;
}
