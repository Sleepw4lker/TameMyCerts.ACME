using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Ports;
using TameMyCerts.Acme.Persistence.Stores;

namespace TameMyCerts.Acme.Server.Accounts;

/// <summary>
/// Deactivates an Account (RFC 8555 §7.3.6) and cancels what it had in flight, as the RFC asks:
/// its pending Authorizations are deactivated, which makes every Order waiting on one invalid
/// and takes every Challenge of theirs out of the Validation queue without an attempt. Valid
/// Authorizations and finished Orders are left as they are; nothing can be done with them once
/// the key is refused, and an administrator may still want to read what was issued.
/// </summary>
/// <remarks>
/// The Account and its pending Authorizations are written in one save. The Validation engine may
/// settle one of those Authorizations at the same moment (ADR 0005); losing that race reloads
/// every row, and the deactivation is applied again over what stands, which is at most one write
/// behind. A second loss in a row is an exceptional condition and surfaces as one. When the
/// other writer was a deactivation of the same Account, there is nothing left to apply: the
/// request answers with the Account as that writer left it, and only the save that deactivated
/// the Account is an Audit Event, and clears the Admin Events of a client that kept failing (ADR 0009).
/// </remarks>
public sealed partial class AccountDeactivation(
    AccountStore accounts,
    AuthorizationStore authorizations,
    TimeProvider clock,
    IAuditSink audit,
    ClientFailureMonitor clientFailures,
    CorrelationContext correlation,
    ILogger<AccountDeactivation> logger)
{
    /// <summary>
    /// Deactivates the Account and its pending Authorizations, saves both, and writes the Audit Event —
    /// unless another request deactivated the Account first, which leaves nothing to save or audit.
    /// </summary>
    /// <param name="account">The Account that signed the deactivation request, as loaded for it.</param>
    /// <param name="cancellationToken">Cancels the reads and the save.</param>
    public async Task DeactivateAsync(Account account, CancellationToken cancellationToken)
    {
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        int deactivatedAuthorizations = await ApplyAsync(account, cancellationToken).ConfigureAwait(false);

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        if (!await accounts.TrySaveAsync(cancellationToken).ConfigureAwait(false))
        {
            if (account.Status == AccountStatus.Deactivated)
            {
                // Another request deactivated it first, with its pending Authorizations, and wrote
                // the Audit Event for it.
                return;
            }

            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            deactivatedAuthorizations = await ApplyAsync(account, cancellationToken).ConfigureAwait(false);
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await accounts.SaveAsync(cancellationToken).ConfigureAwait(false);
        }

        audit.Write(AuditEvents.AccountDeactivatedEvent(
            AuditEnvelope.ForAccount(correlation.Current, account.Thumbprint, account.Id),
            deactivatedAuthorizations));

        clientFailures.AccountDeactivated(account.Id, correlation.Current);

        Log.Deactivated(logger, account.Id, deactivatedAuthorizations);
    }

    /// <summary>Deactivates the Account and its pending Authorizations; returns how many Authorizations went with it.</summary>
    private async Task<int> ApplyAsync(Account account, CancellationToken cancellationToken)
    {
        account.Deactivate();

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        IReadOnlyList<Authorization> pending = await authorizations
            .PendingForAccountAsync(account.Id, clock.GetUtcNow().UtcDateTime, cancellationToken)
            .ConfigureAwait(false);

        foreach (Authorization authorization in pending)
        {
            authorization.Deactivate();
        }

        return pending.Count;
    }

    private static partial class Log
    {
        [LoggerMessage(
            Level = LogLevel.Information,
            Message = "Account {AccountId} was deactivated, with its {PendingAuthorizations} pending Authorizations.")]
        public static partial void Deactivated(ILogger logger, string accountId, int pendingAuthorizations);
    }
}
