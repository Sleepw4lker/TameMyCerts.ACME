using TameMyCerts.Acme.Domain.Accounts;

namespace TameMyCerts.Acme.Domain.Orders;

/// <summary>
/// The ACME Server's record that a given Account has, or has not yet, demonstrated control of one
/// Identifier.
/// </summary>
/// <remarks>
/// Expiry is derived from purpose. A pending Authorization is worth two hours: a client that has
/// not published its response by then is not going to. A valid one is worth a week, which is the
/// reuse window — an Order placed within it for the same Identifier reuses the Authorization
/// rather than asking the server owner to prove control again.
/// </remarks>
public sealed class Authorization : IVersioned
{
    /// <summary>How long a pending Authorization lasts: a client that has not published its response by then is not going to.</summary>
    public static readonly TimeSpan PendingLifetime = TimeSpan.FromHours(2);

    /// <summary>How long a valid Authorization lasts: the reuse window, within which an Order for the same Identifier reuses it.</summary>
    public static readonly TimeSpan ValidLifetime = TimeSpan.FromDays(7);

    /// <summary>
    /// How much of its lifetime a valid Authorization must have left for a new Order to reuse it: an
    /// eighth of <see cref="Order.Lifetime"/>, but between one and 24 hours (21 hours today), as
    /// Let's Encrypt's Boulder does. An Order is invalid once any Authorization it holds has
    /// expired, so one reused with minutes left would turn the Order invalid before the client
    /// could finalize it; a new pending Authorization is created instead.
    /// </summary>
    public static readonly TimeSpan MinimumRemainingForReuse = TimeSpan.FromTicks(
        Math.Clamp(Order.Lifetime.Ticks / 8, TimeSpan.FromHours(1).Ticks, TimeSpan.FromHours(24).Ticks));

    /// <summary>The opaque identifier in the Authorization's URL.</summary>
    public required string Id { get; init; }

    /// <summary>The Account the Authorization belongs to. Only that Account's Orders reuse it.</summary>
    public required string AccountId { get; init; }

    /// <summary>The Account, loaded when Validation needs its key thumbprint.</summary>
    public Account Account { get; init; } = null!;

    /// <summary>The type of the Identifier, stored apart from its value.</summary>
    public required IdentifierType IdentifierType { get; init; }

    /// <summary>The value of the Identifier, stored apart from its type.</summary>
    public required string IdentifierValue { get; init; }

    /// <summary>The Identifier this Authorization is for, put back together from its stored parts.</summary>
    public Identifier Identifier => new(IdentifierType, IdentifierValue);

    /// <summary>The stored state; read through <see cref="StatusAt"/>.</summary>
    public AuthorizationStatus Status { get; set; } = AuthorizationStatus.Pending;

    /// <summary>
    /// When the Authorization was created, with the Order that first asked for it. The table is
    /// clustered on it, so that the retention sweep, which takes the oldest rows, empties whole
    /// pages (ADR 0021).
    /// </summary>
    public required DateTime CreatedAtUtc { get; init; }

    /// <summary>When the Authorization expires: <see cref="PendingLifetime"/> out while pending, <see cref="ValidLifetime"/> from Validation once valid. A standing record's persistUntil can end it sooner.</summary>
    public required DateTime ExpiresAtUtc { get; set; }

    /// <summary>The Challenges offered for the Identifier. One that succeeds makes the Authorization valid.</summary>
    public List<Challenge> Challenges { get; set; } = [];

    /// <inheritdoc/>
    public Guid Version { get; set; } = Guid.NewGuid();

    /// <summary>The state a client sees now: pending and valid Authorizations expire.</summary>
    public AuthorizationStatus StatusAt(DateTime now) =>
        Status is AuthorizationStatus.Pending or AuthorizationStatus.Valid && now >= ExpiresAtUtc
            ? AuthorizationStatus.Expired
            : Status;

    /// <summary>
    /// Whether the client may deactivate it (RFC 8555 §7.5.2): only an Authorization that is still
    /// worth something, pending or valid, has anything to give up.
    /// </summary>
    public bool CanBeDeactivatedAt(DateTime now) => StatusAt(now) is AuthorizationStatus.Pending or AuthorizationStatus.Valid;

    /// <summary>
    /// How long until the next attempt at one of its Challenges, while the Authorization is
    /// pending and one is queued (RFC 8555 §7.5.1); null otherwise.
    /// </summary>
    public TimeSpan? RetryAfterAt(DateTime now) =>
        StatusAt(now) is AuthorizationStatus.Pending
            ? Challenges.Select(challenge => challenge.RetryAfterAt(now)).Min()
            : null;

    /// <summary>
    /// The client gave it up, or the Account it belongs to was deactivated. An Order holding it
    /// is invalid from here, it is never reused, and a Challenge of it queued for Validation
    /// leaves the queue without an attempt.
    /// </summary>
    public void Deactivate() => Status = AuthorizationStatus.Deactivated;

    /// <summary>
    /// The server took it back (RFC 8555 §7.1.6): a third party proved control of its Identifier and
    /// revoked the certificate this Account ordered for it. Like a deactivated one it is never
    /// reused, and an Order holding it is invalid.
    /// </summary>
    public void Revoke() => Status = AuthorizationStatus.Revoked;

    /// <summary>
    /// Records the outcome of one attempt at one of this Authorization's Challenges. Success makes
    /// the Authorization valid, good for the reuse window. A proof that carries an end of its own, a standing record's <c>persistUntil</c>, makes it good only until then if that is sooner. A failure that exhausts the Challenge's
    /// retries fails the Authorization at once — no other Challenge is waited for — while one
    /// that does not leaves both as they were, the Challenge due again after its delay.
    /// </summary>
    public void RecordAttempt(
        Challenge challenge,
        ChallengeError? error,
        DateTime now,
        IReadOnlyList<TimeSpan> retryDelays,
        DateTime? validUntil = null)
    {
        if (error is null)
        {
            challenge.Succeed(now);
            Status = AuthorizationStatus.Valid;
            // Stryker disable once Equality: at equality both branches give the same value
            ExpiresAtUtc = validUntil is { } until && until < now + ValidLifetime ? until : now + ValidLifetime;

            return;
        }

        if (challenge.RecordFailedAttempt(now, error, retryDelays))
        {
            Status = AuthorizationStatus.Invalid;
        }
    }
}
