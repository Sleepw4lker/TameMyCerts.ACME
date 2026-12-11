namespace TameMyCerts.Acme.DirectoryServices.Ports;

/// <summary>
/// A <c>pKIEnrollmentService</c> object: a Certification Authority and the Certificate Templates
/// it publishes.
/// </summary>
/// <param name="CommonName">The object's <c>cn</c>, which names the Certification Authority.</param>
/// <param name="CertificateTemplates">
/// The <c>certificateTemplates</c> attribute: the <c>cn</c> of every Certificate Template this
/// Certification Authority is configured to issue.
/// </param>
/// <param name="SecurityDescriptor">
/// The <c>nTSecurityDescriptor</c> attribute in binary form, read with the SD flags control
/// attached (ADR 0017), or null when the directory returned none. The Certification Authority
/// writes its own permissions here whenever they change, Enroll ("Request Certificates") among
/// them, and this is where the ACME Server reads whether it may request anything at all (ADR 0061).
/// </param>
/// <param name="Certificates">
/// The <c>cACertificate</c> attribute: the DER encoding of the Certification Authority's own
/// certificate, every one the object holds when a renewal left more than one. Empty when the
/// directory returned none. Read to tell a root from a subordinate Certification Authority (ADR 0078).
/// </param>
public sealed record EnrollmentServiceEntry(
    string CommonName,
    IReadOnlyList<string> CertificateTemplates,
    byte[]? SecurityDescriptor,
    IReadOnlyList<byte[]>? Certificates = null);
