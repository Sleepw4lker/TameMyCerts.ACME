using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;

namespace TameMyCerts.Acme.Server.Issuance;

/// <summary>
/// Raises Admin Event 6062 when a Certification Authority starts denying many requests from one
/// Certificate Template with the same disposition, and clears it with 6063 once the denials have
/// subsided (ADR 0009).
/// </summary>
/// <remarks>
/// <para>
/// One denial is the CA's answer to one request, and every one is Audit Event 2002 already. A client
/// can earn its own denials, by what it puts in its CSR, so one Account denied again and again is no
/// condition of the environment (its persistent failures are counted per Account elsewhere). The
/// same Certification Authority, template and disposition denying <see cref="AccountThreshold"/> or
/// more distinct Accounts within <see cref="Window"/> is: a policy module or a template changed under
/// every client at once.
/// </para>
/// <para>
/// A few dispositions no client can cause at all, because they are about what the ACME Server itself
/// chose or is, raise on their first occurrence (<see cref="NeverClientCaused"/>). A denial over the
/// Request Agent Signature is not counted here: the ACME Server signs, not the client, and
/// <see cref="CertificationAuthorityAnswerMonitor"/> reports it as 6068. Nor is a refusal to let the
/// Enrollment Identity submit at all, which is the Certification Authority's own permission and takes
/// its Published Templates out of Servability until a probe says otherwise.
/// </para>
/// <para>
/// The condition clears when the denials in the last <see cref="Window"/> no longer meet the rule:
/// fewer than <see cref="AccountThreshold"/> Accounts, or for a disposition on the list, none at all.
/// The window is measured at every denial and every background cycle, so a condition clears within
/// a cycle of the hour passing without enough denials. Denials from before a clear still count
/// towards the rule while they are in the window, but a condition that begins again begins with the
/// first denial after the clear, never before the clear that ended the last one.
/// </para>
/// </remarks>
public sealed class CertificationAuthorityDenialMonitor
{
    /// <summary>How many distinct Accounts one Certification Authority, template and disposition must deny within <see cref="Window"/>.</summary>
    public const int AccountThreshold = 3;

    /// <summary>The span denials are counted over.</summary>
    public static readonly TimeSpan Window = TimeSpan.FromHours(1);

    /// <summary>
    /// <c>CERTSRV_E_UNSUPPORTED_CERT_TYPE</c>: the Certification Authority does not have the template
    /// loaded. The ACME Server names the template, never the client.
    /// </summary>
    public const int UnsupportedCertificateType = unchecked((int)0x80094800);

    /// <summary>
    /// <c>CERTSRV_E_ENROLL_DENIED</c>: the Certification Authority does not grant the Enrollment
    /// Identity Enroll on itself. The ACME Server submits under its own identity, never the client's.
    /// </summary>
    public const int EnrollDenied = unchecked((int)0x80094011);

    private readonly AdminConditionTracker _tracker;
    private readonly CorrelationContext _correlation;

    /// <summary>Creates the monitor.</summary>
    /// <param name="conditions">Keeps each condition's window of denials.</param>
    /// <param name="correlation">The correlation ID of the denial or the background run that writes an event.</param>
    public CertificationAuthorityDenialMonitor(AdminConditionTrackers conditions, CorrelationContext correlation)
    {
        _tracker = conditions.Track(
            AdminConditionPolicy.SlidingWindow(Window),
            StringComparer.Ordinal,
            AdminEvents.CertificationAuthorityDenyingRequests);
        _correlation = correlation;
    }

    /// <summary>
    /// The dispositions no client can cause, by their <c>HRESULT</c>, which raise on their first
    /// occurrence. The list is short on purpose, and each is documented in the User Guide's chapter
    /// "Admin Events" with the reason.
    /// </summary>
    public static IReadOnlySet<int> NeverClientCaused { get; } = new HashSet<int> { UnsupportedCertificateType, EnrollDenied };

    /// <summary>Counts a denial and raises the condition when the denials now meet the rule.</summary>
    /// <param name="certificationAuthority">The Certification Authority that denied, by name.</param>
    /// <param name="certificateTemplate">The Certificate Template the request was for, by name.</param>
    /// <param name="hResult">The status behind the denial, which is what "the same disposition" compares.</param>
    /// <param name="dispositionMessage">The Certification Authority's own words.</param>
    /// <param name="accountId">The Account whose Order was denied.</param>
    /// <param name="orderId">The Order that was denied, a sample an administrator starts from.</param>
    public void RecordDenial(
        string certificationAuthority,
        string certificateTemplate,
        int hResult,
        string dispositionMessage,
        string accountId,
        string orderId)
    {
        string hResultText = AdminFieldValues.HResult(hResult);
        int threshold = NeverClientCaused.Contains(hResult) ? 1 : AccountThreshold;

        _tracker.Occurred(
            new AdminConditionFact(AdminEventDefinition.ConditionKey(
                nameof(AdminEvents.CertificationAuthorityDenyingRequests),
                certificationAuthority,
                certificateTemplate,
                hResultText))
            {
                SampleId = orderId,
                CountedBy = accountId,
            },
            denials => denials.Distinct >= threshold
                ? new AdminConditionEvent(
                    AdminEvents.CertificationAuthorityDenyingRequests,
                    _correlation.Current,
                    denials.SampleIds,
                    [
                        certificationAuthority,
                        certificateTemplate,
                        hResultText,
                        dispositionMessage,
                        AdminFieldValues.Number(denials.Occurrences),
                        AdminFieldValues.Number(denials.Distinct),
                    ])
                : null,
            _ => new AdminConditionEvent(
                AdminEvents.CertificationAuthorityDenialsSubsided,
                _correlation.Current,
                [],
                [certificationAuthority, certificateTemplate, hResultText]));
    }
}
