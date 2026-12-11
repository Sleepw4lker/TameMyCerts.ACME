namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>
/// One request to a Certification Authority: the client's CSR, forwarded byte for byte, against
/// one Certificate Template (ADR 0001).
/// </summary>
/// <param name="ConfigurationString">The Certification Authority, in the <c>host\CA name</c> form ADCS addresses it by.</param>
/// <param name="CertificateTemplateName">The <c>cn</c> of the Certificate Template, which is how it is named on submission.</param>
/// <param name="CertificateSigningRequestDer">The CSR as the client sent it, DER encoded.</param>
/// <param name="RequestAgentSignedRequest">
/// The CSR wrapped in a PKCS#7 signed by the Request Agent Certificate, DER encoded, which is what
/// is submitted in its place; or null when the CSR goes as a bare request. Set only for a
/// Certificate Template whose issuance requirements demand an authorized signature, and signed
/// before any Certification Authority is tried, since the signature does not depend on which one
/// takes it (ADR 0042). The CSR travels inside the signature untouched.
/// </param>
/// <param name="Attributes">
/// The <c>TmcAcme*</c> request attributes describing the enrolling client, sent in addition to the
/// Certificate Template (ADR 0087). The same on every Certification Authority the submission is tried at.
/// </param>
public sealed record CertificateSubmission(
    string ConfigurationString,
    string CertificateTemplateName,
    byte[] CertificateSigningRequestDer,
    byte[]? RequestAgentSignedRequest = null,
    IReadOnlyList<RequestAttributeEntry>? Attributes = null)
{
    /// <summary>The attribute name the Certification Authority reads the Certificate Template from.</summary>
    public const string CertificateTemplateAttribute = "CertificateTemplate";

    /// <summary>
    /// The attribute string of the submission, <c>name:value</c> lines separated by newlines: the
    /// Certificate Template first, then <see cref="Attributes"/>. The one place it is built, for the
    /// bare request and the Request Agent signature alike.
    /// </summary>
    public string RenderAttributes() => string.Join(
        "\n",
        (Attributes ?? []).Select(attribute => attribute.Line).Prepend(CertificateTemplateAttribute + ":" + CertificateTemplateName));
}
