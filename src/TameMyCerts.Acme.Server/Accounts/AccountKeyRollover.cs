using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Ports;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Protocol;
using TameMyCerts.Acme.Server.Protocol.Jws;
using TameMyCerts.Acme.Server.RateLimiting;

namespace TameMyCerts.Acme.Server.Accounts;

/// <summary>
/// Replaces the key an Account is (RFC 8555 §7.3.5), for a request the current key signed whose
/// payload the new key signed. The Account's URL does not change: it is what the client keeps,
/// and at least one client keeps it forever.
/// </summary>
/// <remarks>
/// The checks are the RFC's, in its order: the inner JWS verifies under the key it embeds and
/// names the same URL as the outer; the keyChange object names the Account in <c>kid</c> and the
/// key that Account has; and no Account is the new key already. The last is decided by the
/// database alone, never by a lookup before the save: two requests can pass such a lookup
/// together, and the unique index on the thumbprint lets exactly one through — so the save is
/// attempted, and what the database holds is read only once it has been refused. The rollover
/// that got through is the one audited; a retry that finds it done writes nothing.
/// <para>
/// A rollover that passed every check spends a permit of the Account's keyChange window just
/// before the save (ADR 0049): each one writes an Audit Event and an Account Key History row, so an
/// Account alternating between two keys could otherwise fill the audit channel at line rate. A
/// request refused by a check writes nothing and costs nothing. The database size limit does not
/// refuse a rollover (ADR 0021): it is how an Account holder answers a compromised key.
/// </para>
/// </remarks>
public sealed partial class AccountKeyRollover(
    JwsRequestReader reader,
    AccountStore accounts,
    KeyChangeRateLimiter limiter,
    AcmeUrls urls,
    IAuditSink audit,
    CorrelationContext correlation,
    ILogger<AccountKeyRollover> logger)
{
    /// <summary>
    /// Checks the keyChange request and, when it holds, gives the Account the new key.
    /// </summary>
    /// <param name="request">The outer request, verified, signed by the Account whose key is to change.</param>
    /// <param name="keyChangeUrl">The URL the request was posted to, which the inner JWS must name too.</param>
    /// <param name="cancellationToken">Cancels reading the inner JWS and the database work.</param>
    public async Task<AccountKeyRolloverResult> RollAsync(
        VerifiedJws request,
        string keyChangeUrl,
        CancellationToken cancellationToken)
    {
        Account account = request.Account!;
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        JwsReadResult inner = await reader.ReadInnerAsync(request.Payload, keyChangeUrl, cancellationToken).ConfigureAwait(false);

        if (!inner.IsVerified)
        {
            return AccountKeyRolloverResult.Refused(inner.Problem);
        }

        if (!AcmePayload.TryRead(inner.Request.Payload, out KeyChangeRequest? change, out AcmeProblem? problem))
        {
            return AccountKeyRolloverResult.Refused(problem);
        }

        string accountUrl = urls.Account(account.Id);

        if (!string.Equals(change.Account, accountUrl, StringComparison.Ordinal))
        {
            return Refused(
                $"The keyChange object's 'account' ('{ProblemDetail.Echo(change.Account ?? "")}') is not the Account " +
                $"that signed the request ('{accountUrl}').");
        }

        AccountKeyParseResult? oldKey = change.OldKey is { } oldJwk ? AccountKey.Parse(oldJwk) : null;

        // A client that sent the private half has disclosed it, and is told so in the words a
        // new key with the same defect gets, not that the key does not match.
        if (oldKey is { DisclosesPrivateKey: true })
        {
            return AccountKeyRolloverResult.Refused(new AcmeProblem
            {
                Type = AcmeProblemTypes.BadPublicKey,
                Status = StatusCodes.Status400BadRequest,
                Detail = oldKey.Failure,
            });
        }

        if (oldKey is not { IsValid: true }
            || !string.Equals(oldKey.Key.Thumbprint, account.Thumbprint, StringComparison.Ordinal))
        {
            return Refused("The keyChange object's 'oldKey' is not the key the Account has now.");
        }

        AccountKey newKey = inner.Request.Key;

        if (string.Equals(newKey.Thumbprint, account.Thumbprint, StringComparison.Ordinal))
        {
            return Refused("The new key in the inner JWS is the key the Account has already.");
        }

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        if (await limiter.RefusalAsync(account.Id, cancellationToken).ConfigureAwait(false) is { } refusal)
        {
            return AccountKeyRolloverResult.Refused(refusal);
        }

        string previousThumbprint = account.Thumbprint;

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        if (await accounts.TryChangeKeyAsync(account, newKey, cancellationToken).ConfigureAwait(false))
        {
            audit.Write(AuditEvents.AccountKeyRolledOverEvent(
                AuditEnvelope.ForAccount(correlation.Current, account.Thumbprint, account.Id),
                previousThumbprint));

            Log.KeyRolledOver(logger, account.Id, account.Thumbprint);

            return AccountKeyRolloverResult.Rolled(account);
        }

        // The save was refused, and the Account has been reloaded to what the database holds.
        // Either the new key is an Account already — another, which is the conflict the RFC names;
        // or this one, when a retry of the same rollover got there first, which is then done — or
        // this Account changed under the request, and a fresh request will be judged against
        // what it is now.
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        Account? holder = await accounts.FindByThumbprintAsync(newKey.Thumbprint, cancellationToken).ConfigureAwait(false);

        if (holder is null)
        {
            return AccountKeyRolloverResult.Refused(new AcmeProblem
            {
                Type = AcmeProblemTypes.Malformed,
                Status = StatusCodes.Status409Conflict,
                Detail = "The Account was changed by another request while this one was being handled. Try again.",
            });
        }

        return string.Equals(holder.Id, account.Id, StringComparison.Ordinal)
            ? AccountKeyRolloverResult.Rolled(holder)
            : Conflict(holder);
    }

    private AccountKeyRolloverResult Conflict(Account holder) => AccountKeyRolloverResult.Conflict(
        new AcmeProblem
        {
            Type = AcmeProblemTypes.Malformed,
            Status = StatusCodes.Status409Conflict,
            Detail = "The new key is already the key of another Account, named in the Location header.",
        },
        urls.Account(holder.Id));

    private static AccountKeyRolloverResult Refused(string detail) =>
        AccountKeyRolloverResult.Refused(AcmeProblem.Malformed(detail));

    private static partial class Log
    {
        [LoggerMessage(
            Level = LogLevel.Information,
            Message = "Account {AccountId} changed its key; the thumbprint is now {Thumbprint}.")]
        public static partial void KeyRolledOver(ILogger logger, string accountId, string thumbprint);
    }
}
