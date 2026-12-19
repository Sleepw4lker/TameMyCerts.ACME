using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.Middleware;
using TameMyCerts.Acme.Server.Protocol;
using TameMyCerts.Acme.Server.RateLimiting;

namespace TameMyCerts.Acme.Server.Orders;

// The duplicate certificate limit: whether certificates for exactly this Identifier set have
// already been issued as often as DuplicateCertificateLimitOptions allows (ADR 0076).
//
// Checked when the Order is placed and counted when the certificate is issued, as Boulder does
// for CertificatesPerFQDNSet: a client that loops is stopped before any Authorization, Challenge or
// Certification Authority work, yet an Order that is never finalized costs nothing against the
// limit. The count is the Issuance Records of the Identifier set (Identifier.SetHash) within the
// window, across Accounts, so it is farm-wide and survives a recycle of the application pool — the
// exception to ADR 0025's per-node counting, since seven days cannot live in process memory.
// Revoked certificates still count, and two Orders placed together may both pass, which is
// accepted as Boulder accepts it.
//
// A refusal is an Audit Event, which ADR 0049 withholds from the other limits' rejections, because
// the point of this one is to let an administrator find the client that keeps ordering the same
// certificate. It cannot be minted at line rate: the newOrder limit has already taken a permit by
// the time this is asked, so at most that many a minute are written for one Account. That is why
// only the tail of an admission asks it with its Audit Event, and the lookup of a held Identifier
// set asks it silently.
public sealed partial class OrderAdmission
{
    /// <summary>The answer to an Order the duplicate certificate limit refuses, or null when it does not.</summary>
    // Stryker disable once String,Boolean: an Order has at least one Identifier, so the fallback is never used; and with no synchronization context, ConfigureAwait(true) is equivalent
    private async Task<AcmeProblem?> DuplicateRefusalAsync(Admission admission, CancellationToken cancellationToken) =>
        await CheckDuplicatesAsync(admission.Account, admission.Identifiers, admission.Origin, cancellationToken).ConfigureAwait(false) is DuplicateCertificateRefusal duplicate
            ? RateLimitRejection.DuplicateCertificateProblemFor(
                duplicate.RetryAfter,
                Identifier.Describe(admission.Identifiers, "no identifier"),
                duplicate.Count,
                duplicate.Window)
            : null;

    /// <summary>
    /// The refusal, with how long the client should wait before ordering these Identifiers again, when
    /// the limit is spent; null when the Order is within it, or the limit is off.
    /// </summary>
    /// <param name="account">The Account that asked, named in the Audit Event.</param>
    /// <param name="identifiers">The Identifiers the Order is for.</param>
    /// <param name="origin">Where the request came from, named in the Audit Event.</param>
    /// <param name="cancellationToken">Cancels the database work.</param>
    private async Task<DuplicateCertificateRefusal?> CheckDuplicatesAsync(
        Account account,
        IReadOnlyList<Identifier> identifiers,
        RequestOrigin origin,
        CancellationToken cancellationToken)
    {
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        DuplicateCertificateRefusal? refusal = await DuplicateRefusalForAsync(identifiers, cancellationToken).ConfigureAwait(false);

        if (refusal is null)
        {
            return null;
        }

        int seconds = RetryAfterHeader.Seconds(refusal.RetryAfter);

        // Stryker disable once String: an Order has at least one Identifier, so the fallback is never used.
        string described = Identifier.Describe(identifiers, "no identifier");
        string caller = CallerName.Of(origin);
        Log.DuplicateCertificateRefused(logger, account.Id, described, caller, refusal.Count, refusal.Window, seconds);
        audit.Write(AuditEvents.DuplicateCertificateRefusedEvent(
            AuditEnvelope.ForAccount(correlation.Current, account.Thumbprint, account.Id),
            identifiers,
            origin.SourceAddress,
            origin.UserAgent,
            origin.ProxyAddress,
            seconds));

        return refusal;
    }

    /// <summary>
    /// Whether the limit would let one more certificate be ordered for these Identifiers, asked
    /// without the log line and the Audit Event of a refusal: what decides whether a renewal of a
    /// held Identifier set may skip the newOrder limit (ADR 0049). A refusal must not come without
    /// a newOrder permit, so such a renewal is counted instead and then asks <see cref="CheckDuplicatesAsync"/>.
    /// </summary>
    /// <param name="identifiers">The Identifiers the Order is for.</param>
    /// <param name="cancellationToken">Cancels the database work.</param>
    // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
    private async Task<bool> DuplicatesAllowAsync(IReadOnlyList<Identifier> identifiers, CancellationToken cancellationToken) =>
        await DuplicateRefusalForAsync(identifiers, cancellationToken).ConfigureAwait(false) is null;

    private async Task<DuplicateCertificateRefusal?> DuplicateRefusalForAsync(
        IReadOnlyList<Identifier> identifiers,
        CancellationToken cancellationToken)
    {
        RateLimitingOptions current = options.CurrentValue;
        DuplicateCertificateLimitOptions limit = current.DuplicateCertificate;

        if (!current.Enabled || limit.Count is 0)
        {
            return null;
        }

        // A window reaching back past the first date there is counts every certificate still
        // recorded, as an Account dormancy that long means never, rather than failing every newOrder.
        DateTime now = clock.GetUtcNow().UtcDateTime;
        // Stryker disable once Equality: a window exactly as long as the time since the first date there is reaches back to that date, so both branches give DateTime.MinValue
        DateTime since = limit.Window >= now - DateTime.MinValue ? DateTime.MinValue : now - limit.Window;
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        IReadOnlyList<DateTime> issued = await records
            .IssuedSinceAsync(Identifier.SetHash(identifiers), since, cancellationToken)
            .ConfigureAwait(false);

        if (issued.Count < limit.Count)
        {
            return null;
        }

        // The count falls below the limit when enough of the oldest certificates have aged out of
        // the window, and that is when the next one becomes available: never, for a window that
        // reaches past the last date there is.
        DateTime oldest = issued[issued.Count - limit.Count];
        // Stryker disable once Equality: at equality oldest + limit.Window is DateTime.MaxValue, the value the other branch gives
        DateTime agesOut = limit.Window >= DateTime.MaxValue - oldest ? DateTime.MaxValue : oldest + limit.Window;
        return new DuplicateCertificateRefusal(agesOut - now, limit.Count, limit.Window);
    }

    private static partial class Log
    {
        [LoggerMessage(
            Level = LogLevel.Information,
            Message = "The DuplicateCertificate rate limit refused an Order of Account {AccountId} for {Identifiers} from {Caller}: " +
                "{Count} certificates were already issued for exactly these identifiers within {Window}; retry after {RetryAfterSeconds} seconds.")]
        public static partial void DuplicateCertificateRefused(
            ILogger logger, string accountId, string identifiers, string caller, int count, TimeSpan window, int retryAfterSeconds);
    }
}
