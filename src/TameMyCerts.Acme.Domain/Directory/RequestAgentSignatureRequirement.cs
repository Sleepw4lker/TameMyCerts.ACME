using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Domain.Directory;

/// <summary>
/// What a Certificate Template demands of a signature on a submission, and what the host can
/// actually put there.
/// </summary>
/// <remarks>
/// Both halves belong together because neither decides anything alone: a demand with no
/// certificate to meet it is a servability defect, a certificate with no demand is never used, and
/// a Certificate Template is served only when the two agree.
/// </remarks>
/// <param name="RequiredCount">
/// The <c>msPKI-RA-Signature</c> attribute: how many authorized signatures the Certificate
/// Template's issuance requirements demand. Zero for the overwhelming majority of templates, and
/// the only value above zero that can be served is one.
/// </param>
/// <param name="Certificate">
/// Which Request Agent Certificate signs for this template, chosen from the store at the last
/// discovery refresh.
/// </param>
public sealed record RequestAgentSignatureRequirement(
    int RequiredCount,
    RequestAgentCertificateChoice Certificate)
{
    /// <summary>A Certificate Template that demands no signature: what almost every template says.</summary>
    public static readonly RequestAgentSignatureRequirement None =
        new(0, RequestAgentCertificateChoice.None);

    /// <summary>Whether this Certificate Template demands a Request Agent Signature at all.</summary>
    public bool IsDemanded => RequiredCount > 0;

    /// <summary>
    /// The Request Agent Certificate a submission against this template signs with, or null when
    /// it is submitted as a bare certificate signing request.
    /// </summary>
    public RequestAgentCertificate? Signer => IsDemanded ? Certificate.Selected : null;
}
