using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Renewal;

namespace TameMyCerts.Acme.Server.Orders;

// The newOrder allowance: whether an Account may place one more Order, by the newOrder limit, the
// per-address budget of Identifiers, and the Renewal Exemption that releases a renewal from both
// (ADR 0049).
//
// A Template Revision bump, or a Superseded Template, tells every client holding a certificate
// from that template to renew at once, which is the point of ADR 0012 and ADR 0062. Throttling a
// re-enrollment an administrator deliberately triggered would defeat it, and so would throttling
// a fleet's routine renewals that one Account places for every host it manages. A renewal is
// recognised two ways: by a Replacement Claim whose Predecessor Certificate is inside its Renewal
// Window (ReleasesReplacementOf), or by an Identifier set equal to that of a certificate the same
// Account holds, which RenewedAsync looks up for a client that sends no claim or whose claim earns
// nothing.
//
// So the exemption is a full release rather than a second, larger window: a bigger number would
// re-introduce the same throttling later. What bounds it is not a window but the certificate
// renewed: its Issuance Record keeps when an Order renewing it was granted the exemption, and a
// certificate that has granted one grants no other (ADR 0049). The Replacement Claim alone could
// not bound it: RFC 9773 §5 releases a claim when its Order becomes invalid, and the Account can
// make its own Order invalid at any time by deactivating an Authorization. A later Order renewing
// the same certificate is counted like any other.
//
// The window is derived with RenewalWindow.For directly and not through the renewal information
// resource, which writes to the Issuance Record the first time it finds a certificate stale.
// Placing an Order should not have that side effect.
public sealed partial class OrderAdmission
{
    /// <summary>
    /// Whether a Replacement Claim that stands earns the Renewal Exemption: its Predecessor
    /// Certificate is inside its Renewal Window and has granted no exemption yet.
    /// </summary>
    /// <param name="predecessor">The Predecessor Certificate the claim named, or null when the Order carried no claim that stands.</param>
    private bool ReleasesReplacementOf(IssuanceRecord? predecessor) =>
        predecessor is not null && !predecessor.IsRenewalExemptionGranted && IsInRenewalWindow(predecessor);

    /// <summary>
    /// Whether the Order may be placed: exempt and so uncounted, allowed and counted, or refused
    /// because the Account has spent its window.
    /// </summary>
    /// <param name="admission">
    /// The Order, with the certificate whose Renewal Exemption it is granted, already found to earn
    /// it, or none when the Order is to be counted.
    /// </param>
    /// <param name="cancellationToken">Cancels the wait, of which a fixed window with no queue has none.</param>
    private async Task<NewOrderAllowanceResult> DecideAsync(Admission admission, CancellationToken cancellationToken)
    {
        if (admission.IsExempt)
        {
            return NewOrderAllowanceResult.Exempt;
        }

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        if (await limiter.RefusalAsync(admission.Account.Id, cancellationToken).ConfigureAwait(false) is { } refusal)
        {
            return NewOrderAllowanceResult.Refused(refusal);
        }

        int identifierCount = admission.Identifiers.Count;

        // After the Account permit, and not before: an Account over its own window hears that, and
        // an Order refused here has spent the Account permit as any refused Order does. One permit
        // per Identifier, taken together, so an Order that does not fit leaves the budget untouched.
        return identifierBudget.TryAcquire(admission.Address, identifierCount, out TimeSpan timeLeft)
            ? NewOrderAllowanceResult.Allowed
            : NewOrderAllowanceResult.IdentifierBudgetRefused(
                timeLeft,
                identifierCount,
                identifierBudget.PermitLimit,
                identifierBudget.Window);
    }

    private bool IsInRenewalWindow(IssuanceRecord predecessor)
    {
        // Where the template stands is judged as the renewal information resource judges it, so
        // that the window a client was advised is the window the exemption honours.
        DateTime now = clock.GetUtcNow().UtcDateTime;
        var window = RenewalWindow.For(predecessor, profiles.StandingOf(predecessor), now);

        return now >= window.StartUtc && now < window.EndUtc;
    }
}
