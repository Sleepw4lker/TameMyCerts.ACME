using TameMyCerts.Acme.Domain.Administration;

namespace TameMyCerts.Acme.Server.Issuance;

/// <summary>
/// The Request Agent Certificates that could not sign at finalize, one condition per certificate:
/// Admin Event 6527 when signing with one fails, 6528 when it signs again or discovery stops
/// selecting it (ADR 0009, ADR 0042).
/// </summary>
/// <remarks>
/// A signature that fails is this host's fault, never a client's: the certificate discovery chose
/// has left the store or its key has become unusable. So the first failure is the condition, and
/// the first success with the same certificate clears it. A replacement picked up by discovery
/// signs with another thumbprint, so the old one may never sign again: the background cycle tells
/// this which certificates discovery still selects for a template that demands a signature
/// (<see cref="Health.RequestAgentCertificateWorkUnit"/>), and the condition of any other clears.
/// Only a finalize raises the condition, so while it stays active and no finalize signs with that
/// certificate, the flood control writes it again daily from the background cycle, with the
/// failure last raised.
/// </remarks>
public sealed class RequestAgentSigningConditions(AdminConditionTrackers conditions, TimeProvider clock)
{
    /// <summary>The prefix of the condition's key; the certificate's thumbprint follows.</summary>
    public const string Condition = ConditionName + "/";

    private const string ConditionName = "RequestAgentSigning";

    private readonly AdminConditionTracker _conditions = conditions.Track(AdminConditionPolicy.ClearOnAbsence, StringComparer.Ordinal, AdminEvents.RequestAgentSigningFailing);

    /// <summary>Signing with the certificate failed, for the reason given.</summary>
    // Stryker disable once Initializer: not strictly equivalent; the tracker dates a new condition by the same clock, read again a moment later with nothing in between, and Since is written to the second
    public void Failed(string thumbprint, string reason, string correlationId) =>
        _conditions.Present(
            new AdminConditionFact(AdminEventDefinition.ConditionKey(ConditionName, thumbprint)) { Since = clock.GetUtcNow() },
            _ => new AdminConditionEvent(AdminEvents.RequestAgentSigningFailing, correlationId, [], [thumbprint, reason]),
            _ => SigningSucceeded(thumbprint, correlationId));

    /// <summary>Signing with the certificate succeeded.</summary>
    public void Succeeded(string thumbprint, string correlationId) =>
        _conditions.Absent(AdminEventDefinition.ConditionKey(ConditionName, thumbprint), _ => SigningSucceeded(thumbprint, correlationId));

    /// <summary>
    /// Discovery selects only the given certificates for the templates that demand a signature: a
    /// certificate that could not sign and is not among them is no longer asked to, so its condition clears.
    /// </summary>
    public void Selected(IReadOnlySet<string> thumbprints, string correlationId)
    {
        foreach (string condition in _conditions.Conditions)
        {
            string thumbprint = condition[Condition.Length..];

            if (!thumbprints.Contains(thumbprint))
            {
                _conditions.Absent(condition, _ => SigningSucceeded(thumbprint, correlationId));
            }
        }
    }

    private static AdminConditionEvent SigningSucceeded(string thumbprint, string correlationId) =>
        new(AdminEvents.RequestAgentSigningSucceeded, correlationId, [], [thumbprint]);
}
