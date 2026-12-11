using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;

namespace TameMyCerts.Acme.Server.Issuance;

/// <summary>
/// Raises Admin Events 6064 to 6068 when a Certification Authority answers in a way a Servable
/// template never should, and clears them with 6069: 6064 and 6068 at the next certificate issued
/// from the same Certification Authority and template, and every one once the answer has not come
/// again for <see cref="QuietAfter"/> (ADR 0009).
/// </summary>
/// <remarks>
/// <para>
/// A request held for manager approval, a request failed, a certificate that cannot be read, a held
/// certificate that is not the one on the Issuance Record, and a refused Request Agent Signature are
/// each a misconfiguration at the Certification Authority or of the template, never anything a client
/// did: the first occurrence is written. Further ones of the same kind, for the same Certification
/// Authority and template, are counted, and the flood control writes the condition again with the
/// count once a day while they continue.
/// </para>
/// <para>
/// Every finalize is a submission to the Certification Authority, so a certificate it issues for the
/// same template is a measurement of its own. It shows the template no longer holds every request
/// for approval, and that the Certification Authority accepts the Request Agent Signature again, so
/// 6064 and 6068 clear at once. It shows nothing about the other three: a failed request can depend on
/// the request's content, and one certificate that could be read, or one held certificate that matches,
/// does not show the next will. For those, a day without another occurrence is taken as the end of
/// it, the span after which the flood control would otherwise write the condition again.
/// </para>
/// </remarks>
public sealed class CertificationAuthorityAnswerMonitor
{
    /// <summary>How long without another occurrence before a condition is taken as cleared.</summary>
    public static readonly TimeSpan QuietAfter = AdminEventFloodControl.RepeatInterval;

    private static readonly AdminEventDefinition[] s_clearedByIssuance =
    [
        AdminEvents.CertificationAuthorityHeldRequestPending,
        AdminEvents.RequestAgentSignatureRefused,
    ];

    private readonly AdminConditionTracker _tracker;
    private readonly CorrelationContext _correlation;

    /// <summary>Creates the monitor.</summary>
    /// <param name="conditions">Keeps each condition, its count and its quiet period.</param>
    /// <param name="correlation">The correlation ID of the answer, or of the run that clears a condition.</param>
    public CertificationAuthorityAnswerMonitor(AdminConditionTrackers conditions, CorrelationContext correlation)
    {
        _tracker = conditions.Track(
            AdminConditionPolicy.ClearAfterQuietPeriod(QuietAfter, AdminConditionCount.SinceBeginning),
            StringComparer.Ordinal,
            AdminEvents.CertificationAuthorityHeldRequestPending,
            AdminEvents.CertificationAuthorityFailedRequest,
            AdminEvents.CertificationAuthorityCertificateUnreadable,
            AdminEvents.CertificationAuthorityHeldCertificateDiffers,
            AdminEvents.RequestAgentSignatureRefused);
        _correlation = correlation;
    }

    /// <summary>Counts an answer a Servable template should never produce, and raises its condition.</summary>
    /// <param name="kind">The event that describes the answer: one of 6064 to 6068.</param>
    /// <param name="certificationAuthority">The Certification Authority that answered, by name.</param>
    /// <param name="certificateTemplate">The Certificate Template the request was for, by name.</param>
    /// <param name="requestId">The request identifier the Certification Authority gave it; 0 when none.</param>
    /// <param name="hResult">The status the Certification Authority reported; 0 when none applies.</param>
    /// <param name="detail">What the Certification Authority said, or what was wrong with its answer.</param>
    /// <param name="orderId">The Order it was for, a sample an administrator starts from.</param>
    public void Record(
        AdminEventDefinition kind,
        string certificationAuthority,
        string certificateTemplate,
        int requestId,
        int hResult,
        string detail,
        string orderId)
    {
        string correlationId = _correlation.Current;

        _tracker.Occurred(
            new AdminConditionFact(AdminEventDefinition.ConditionKey(kind.Name, certificationAuthority, certificateTemplate)) { SampleId = orderId },
            answers => new AdminConditionEvent(
                kind,
                correlationId,
                answers.SampleIds,
                [
                    certificationAuthority,
                    certificateTemplate,
                    AdminFieldValues.Number(requestId),
                    AdminFieldValues.HResult(hResult),
                    detail,
                    AdminFieldValues.Number(answers.Occurrences),
                ]),
            answers => Cleared(kind, certificationAuthority, certificateTemplate, answers));
    }

    /// <summary>
    /// Clears at once the conditions a certificate issued from the Certification Authority for the
    /// template disproves: a request held pending (6064) and a refused Request Agent Signature (6068).
    /// </summary>
    /// <param name="certificationAuthority">The Certification Authority that issued, by name.</param>
    /// <param name="certificateTemplate">The Certificate Template the certificate was issued from, by name.</param>
    public void Issued(string certificationAuthority, string certificateTemplate)
    {
        foreach (AdminEventDefinition kind in s_clearedByIssuance)
        {
            _tracker.Absent(
                AdminEventDefinition.ConditionKey(kind.Name, certificationAuthority, certificateTemplate),
                answers => Cleared(kind, certificationAuthority, certificateTemplate, answers));
        }
    }

    private AdminConditionEvent Cleared(AdminEventDefinition kind, string certificationAuthority, string certificateTemplate, AdminConditionEpisode answers) =>
        new(
            AdminEvents.CertificationAuthorityAnswerCleared,
            _correlation.Current,
            [],
            [certificationAuthority, certificateTemplate, AdminFieldValues.Number(kind.Id), AdminFieldValues.Number(answers.Occurrences)]);
}
