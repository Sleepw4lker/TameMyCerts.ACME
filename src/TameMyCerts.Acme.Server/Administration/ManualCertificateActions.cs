using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;

namespace TameMyCerts.Acme.Server.Administration;

/// <summary>
/// Writes Admin Event 6016 for each certificate a Certification Authority holds that an
/// administrator must revoke or find by hand, and holds each Certification Authority to
/// <see cref="AdminEvents.ManualCertificateActionsPerWindow"/> of them an hour, summarising the rest
/// in one 6017 (ADR 0009).
/// </summary>
/// <remarks>
/// <para>
/// Not a condition with a beginning and an end: each certificate is one event, written through the
/// flood control's <see cref="AdminEventFloodControl.Occur"/>, to which only its hourly cap applies.
/// The cap per Certification Authority comes first, so that one misconfigured Certification
/// Authority issuing every certificate wrong cannot use up the hour for every other condition.
/// </para>
/// <para>
/// A revocation a client asked for and the Certification Authority failed is not one of these:
/// Audit Event 3002 records it, and the cause, a Certification Authority whose revocation path is
/// blocked or whose permission is missing, is an Admin Event of its own (6005, 6006).
/// </para>
/// </remarks>
public sealed class ManualCertificateActions(AdminEventFloodControl floodControl, CorrelationContext correlation, TimeProvider clock)
{
    private readonly AdminOccurrenceCap _cap = new(
        floodControl,
        AdminEvents.ManualCertificateActionsPerWindow,
        AdminEvents.ManualCertificateActionWindow,
        StringComparer.OrdinalIgnoreCase,
        Summary);

    /// <summary>Reports a certificate that must be revoked or found by hand.</summary>
    /// <param name="action">The certificate, and why.</param>
    public void Report(ManualCertificateAction action)
    {
        DateTimeOffset now = clock.GetUtcNow();

        _cap.Occur(action.CertificationAuthority, now, () =>
        {
            string condition = AdminEventDefinition.ConditionKey(
                nameof(AdminEvents.CertificateRequiresManualAction),
                action.CertificationAuthority,
                action.SerialNumber ?? action.OrderId);

            return AdminEvents.CertificateRequiresManualAction.Create(
                AdminEventEnvelope.ForOccurrence(condition, now, correlation.Current),
                action.CertificationAuthority,
                action.SerialNumber ?? AdminFieldValues.NotApplicable,
                action.RequestId is int requestId ? AdminFieldValues.Number(requestId) : AdminFieldValues.NotApplicable,
                action.OrderId,
                action.Cause.ToString(),
                action.RevocationOutcome ?? AdminFieldValues.NotApplicable,
                action.Command);
        });
    }

    /// <summary>
    /// Ends every Certification Authority's window that is over, writing its summary if anything
    /// was held back. <see cref="Report"/> does the same first; this is for when no report comes.
    /// </summary>
    public void FlushSuppressed() => _cap.Tick(clock.GetUtcNow());

    /// <summary>The 6017 of one Certification Authority's hour, counting what it held back.</summary>
    private static AdminEvent Summary(AdminOccurrencesHeldBack heldBack) =>
        AdminEvents.CertificatesRequiringManualActionSuppressed.Create(
            AdminEventEnvelope.ForOccurrence(
                AdminEventDefinition.ConditionKey(nameof(AdminEvents.CertificatesRequiringManualActionSuppressed), heldBack.Scope),
                heldBack.Start,
                CorrelationContext.None),
            heldBack.Scope,
            AdminFieldValues.Number(heldBack.Count),
            EventFieldValues.Timestamp(heldBack.End.UtcDateTime));
}
