namespace TameMyCerts.Acme.DirectoryServices.Ports;

/// <summary>One read of the Public Key Services container, taken as a whole so that the view built from it is consistent.</summary>
/// <param name="EnrollmentServices">Every enrollment service object: the Certification Authorities and what each publishes.</param>
/// <param name="CertificateTemplates">Every Certificate Template object.</param>
/// <param name="EnrollmentIdentity">
/// The Enrollment Identity as the directory sees the bind that made this read, or null when the
/// directory could not say; <paramref name="EnrollmentIdentityUnresolved"/> then says why.
/// </param>
/// <param name="EnrollmentIdentityUnresolved">
/// Why <paramref name="EnrollmentIdentity"/> is null, in the directory's words, and null when it
/// is not.
/// </param>
/// <param name="EnterpriseOids">
/// Every <c>msPKI-Enterprise-Oid</c> object of the OID container, for the names of custom Application
/// Policies; null or empty when there are none or the container could not be read, which leaves such
/// a usage shown by its OID.
/// </param>
public sealed record ActiveDirectorySnapshot(
    IReadOnlyList<EnrollmentServiceEntry> EnrollmentServices,
    IReadOnlyList<CertificateTemplateEntry> CertificateTemplates,
    DirectoryPrincipal? EnrollmentIdentity,
    string? EnrollmentIdentityUnresolved,
    IReadOnlyList<EnterpriseOidEntry>? EnterpriseOids = null);
