using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Server.Issuance;

/// <summary>
/// How a <see cref="CertificationAuthoritySubmission"/> across the Certification Authorities publishing
/// the Certificate Template ended. Which disposition an answer carried is for
/// <see cref="OrderFinalization"/> to interpret.
/// </summary>
internal abstract record CertificationAuthoritySubmissionOutcome
{
    private CertificationAuthoritySubmissionOutcome()
    {
    }

    /// <summary>A Certification Authority answered the submission.</summary>
    /// <param name="Result">What it answered.</param>
    /// <param name="ConfigurationString">The configuration string of the Certification Authority that answered.</param>
    internal sealed record Submitted(CertificateSubmissionResult Result, string ConfigurationString) : CertificationAuthoritySubmissionOutcome;

    /// <summary>
    /// Nothing arrived anywhere that was asked, and a Certification Authority too busy to be asked
    /// might have taken it: the Order may stay ready (ADR 0061).
    /// </summary>
    /// <param name="Busy">The Certification Authorities that had every call allowed in flight busy.</param>
    internal sealed record AllUnreached(List<string> Busy) : CertificationAuthoritySubmissionOutcome;

    /// <summary>
    /// No Certification Authority took the request, and at least one refused the Enrollment Identity
    /// with none busy, or failed in a way that may have been its own: the Order fails.
    /// </summary>
    /// <param name="Failures">The Certification Authorities that failed, each with its failure.</param>
    /// <param name="Refusals">The Certification Authorities that refused the Enrollment Identity, each with its reason.</param>
    /// <param name="RefusalCode">The HRESULT of the last refusal, or 0 when there was none.</param>
    internal sealed record Refused(List<string> Failures, List<string> Refusals, int RefusalCode) : CertificationAuthoritySubmissionOutcome;

    /// <summary>
    /// The submission failed after the request was handed to a Certification Authority, in a way
    /// that does not show whether it arrived: that one may hold it, so no other was tried, and the
    /// intent still names it. The Order fails as an orphaned submission (ADR 0061).
    /// </summary>
    internal sealed record OutcomeUnknown : CertificationAuthoritySubmissionOutcome;

    /// <summary>
    /// The intent could not be rewritten to name the next Certification Authority, because another
    /// writer, normally the orphan sweep, changed the Order: nothing was sent to it, and the Order
    /// stays as that writer left it (ADR 0061).
    /// </summary>
    internal sealed record StoppedAfterLostIntent : CertificationAuthoritySubmissionOutcome;
}
