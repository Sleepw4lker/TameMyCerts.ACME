using System.Buffers.Text;
using System.Security.Cryptography;

namespace TameMyCerts.Acme.Domain.Orders;

/// <summary>
/// One offered method of demonstrating control of an Identifier, and the queue entry for its
/// Validation: a processing Challenge whose next attempt is due is what the Validation engine
/// picks up (ADR 0005 — the queue is the database, not a structure in memory).
/// </summary>
/// <remarks>
/// A Challenge being retried stays processing and carries no error; the error attaches only on
/// reaching the terminal state. That reconciles the RFC 8555 erratum permitting retries with a
/// client constraint: at least one client's parser cannot survive a nested object inside a
/// challenge, and an error is one.
/// </remarks>
public sealed class Challenge : IVersioned
{
    /// <summary>Room for a problem detail that quotes what a server owner's host answered, and no more.</summary>
    public const int MaximumErrorDetailLength = 1024;

    /// <summary>RFC 8555 §8.3 asks for at least 128 bits of entropy; this is twice that.</summary>
    private const int TokenBytes = 32;

    /// <summary>The opaque identifier in the Challenge's URL.</summary>
    public required string Id { get; init; }

    /// <summary>The Authorization the Challenge demonstrates control for.</summary>
    public required string AuthorizationId { get; init; }

    /// <summary>The Authorization, when loaded with the Challenge.</summary>
    public Authorization Authorization { get; init; } = null!;

    /// <summary>The challenge type, for example <c>http-01</c>.</summary>
    public required string Type { get; init; }

    /// <summary>The random value the client proves it received, base64url with no padding.</summary>
    public required string Token { get; init; }

    /// <summary>
    /// When the Challenge was created, with its Authorization. The table is clustered on it, so
    /// that the Challenges that go with the oldest Authorizations empty whole pages (ADR 0021).
    /// </summary>
    public required DateTime CreatedAtUtc { get; init; }

    /// <summary>Where the Challenge stands. A Challenge being retried stays <see cref="ChallengeStatus.Processing"/>.</summary>
    public ChallengeStatus Status { get; set; } = ChallengeStatus.Pending;

    /// <summary>When an attempt succeeded. Null until one has.</summary>
    public DateTime? ValidatedAtUtc { get; set; }

    /// <summary>Failed attempts so far. Counted in failures so that the retry schedule indexes it directly.</summary>
    public int FailedAttempts { get; set; }

    /// <summary>When the Validation engine should next attempt this Challenge. Null when it should not.</summary>
    public DateTime? NextAttemptAtUtc { get; set; }

    /// <summary>The problem type of the attempt that failed the Challenge. Null until it fails, and while it is being retried.</summary>
    public string? ErrorType { get; set; }

    /// <summary>The problem detail of the attempt that failed the Challenge, cut to <see cref="MaximumErrorDetailLength"/>. Null until it fails.</summary>
    public string? ErrorDetail { get; set; }

    /// <inheritdoc/>
    public Guid Version { get; set; } = Guid.NewGuid();

    /// <summary>The error the Challenge failed with, as one value. Null while it has not failed.</summary>
    public ChallengeError? Error => ErrorType is null ? null : new ChallengeError(ErrorType, ErrorDetail!);

    /// <summary>A fresh token: base64url with no padding, which is the only alphabet every client's file path and DNS record can carry.</summary>
    public static string NewToken() => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(TokenBytes));

    /// <summary>
    /// How long until the Validation engine next attempts the Challenge, which is when a client
    /// should look again (RFC 8555 §8.2). Zero or less when the attempt is due; null when none is
    /// queued.
    /// </summary>
    public TimeSpan? RetryAfterAt(DateTime now) =>
        Status is ChallengeStatus.Processing && NextAttemptAtUtc is DateTime next ? next - now : null;

    /// <summary>The client asked for the Challenge to be attempted: it is queued for the next cycle.</summary>
    public void Begin(DateTime now)
    {
        Status = ChallengeStatus.Processing;
        NextAttemptAtUtc = now;
    }

    /// <summary>
    /// Takes the Challenge out of the queue without an outcome: another Challenge of the same
    /// Authorization got there first, and this one goes back to being merely offered.
    /// </summary>
    public void Withdraw()
    {
        Status = ChallengeStatus.Pending;
        NextAttemptAtUtc = null;
    }

    /// <summary>Records a successful attempt: the Challenge is valid and leaves the queue.</summary>
    public void Succeed(DateTime now)
    {
        Status = ChallengeStatus.Valid;
        ValidatedAtUtc = now;
        NextAttemptAtUtc = null;
    }

    /// <summary>
    /// Records one failed attempt. While the schedule has a delay left the Challenge stays
    /// processing, with no error, until that delay has passed; otherwise it fails with the error
    /// of this last attempt. Returns whether it failed.
    /// </summary>
    public bool RecordFailedAttempt(DateTime now, ChallengeError error, IReadOnlyList<TimeSpan> retryDelays)
    {
        FailedAttempts++;

        if (FailedAttempts <= retryDelays.Count)
        {
            NextAttemptAtUtc = now + retryDelays[FailedAttempts - 1];

            return false;
        }

        Fail(error);

        return true;
    }

    /// <summary>Fails the Challenge with the given error and takes it out of the queue, cutting a long detail to <see cref="MaximumErrorDetailLength"/>.</summary>
    public void Fail(ChallengeError error)
    {
        Status = ChallengeStatus.Invalid;
        NextAttemptAtUtc = null;
        ErrorType = error.Type;
        ErrorDetail = UntrustedText.Cut(error.Detail, MaximumErrorDetailLength);
    }
}
