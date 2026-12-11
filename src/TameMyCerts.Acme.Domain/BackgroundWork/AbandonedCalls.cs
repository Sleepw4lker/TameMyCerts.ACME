using System.Collections.Concurrent;

namespace TameMyCerts.Acme.Domain.BackgroundWork;

/// <summary>
/// Makes calls that cannot be cancelled, such as a bind to a domain controller or a COM call to a
/// Certification Authority, within a deadline, and keeps the Abandoned Calls: those that missed it
/// and were left to finish on their own thread, at most one for each target (ADR 0005).
/// </summary>
/// <remarks>
/// The deadline is the caller's own value, not a setting: what counts as stale is derived from it
/// (ADR 0028). Targets are told apart by an ordinal key that ignores case.
/// </remarks>
/// <param name="deadline">The longest a call is waited for.</param>
/// <param name="clock">The clock the deadline runs on and late returns are timed with.</param>
public sealed class AbandonedCalls(TimeSpan deadline, TimeProvider clock)
{
    // The calls abandoned at their deadline and not yet returned, by target, with when each was started.
    private readonly ConcurrentDictionary<string, DateTimeOffset> _abandoned = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Makes <paramref name="call"/>, unless the last call to <paramref name="target"/> is still
    /// outstanding, and waits for it no longer than the deadline. A call that misses the deadline is
    /// abandoned, not cancelled: it is remembered under <paramref name="target"/> until it returns,
    /// when <paramref name="returnedLate"/> is told once how long it took and by how much it missed,
    /// and its result, or its failure, is discarded. Either way, what is thrown is a
    /// <see cref="TimeoutException"/> carrying <paramref name="expired"/>'s text for the time the
    /// outstanding call started. A <see cref="TimeoutException"/> the call throws by itself is its
    /// own failure and passes through as it is, with nothing abandoned.
    /// </summary>
    /// <typeparam name="T">What the call answers.</typeparam>
    /// <param name="target">The key of what the call goes to; one call to it may be outstanding.</param>
    /// <param name="startedAt">When the call counts as started, as the caller tells the time.</param>
    /// <param name="call">Starts the call.</param>
    /// <param name="expired">The message for a call outstanding since the time it is given.</param>
    /// <param name="returnedLate">Told how long an abandoned call took, and how late it was, when it returns.</param>
    /// <param name="cancellationToken">Stops the wait, not the call.</param>
    /// <returns>What the call answered within the deadline.</returns>
    public async Task<T> CallAsync<T>(
        string target,
        DateTimeOffset startedAt,
        Func<Task<T>> call,
        Func<DateTimeOffset, string> expired,
        Action<TimeSpan, TimeSpan> returnedLate,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(call);
        ArgumentNullException.ThrowIfNull(expired);

        if (_abandoned.TryGetValue(target, out DateTimeOffset outstandingSince))
        {
            throw new TimeoutException(expired(outstandingSince));
        }

        Task<T> pending = call();

        try
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            return await pending.WaitAsync(deadline, clock, cancellationToken).ConfigureAwait(false);
        }
        catch (TimeoutException) when (!pending.IsCompleted)
        {
            // Remembered before anything waits on its return, so that a call returning at this
            // very moment still clears what it left behind.
            _abandoned[target] = startedAt;
            _ = ForgetOnReturnAsync(target, pending, startedAt, returnedLate);

            throw new TimeoutException(expired(startedAt));
        }
    }

    private async Task ForgetOnReturnAsync(
        string target,
        Task pending,
        DateTimeOffset startedAt,
        Action<TimeSpan, TimeSpan> returnedLate)
    {
        // Whatever it ended in is discarded: the next call asks afresh.
        await pending.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);

        TimeSpan elapsed = clock.GetUtcNow() - startedAt;
        _abandoned.TryRemove(target, out _);
        returnedLate(elapsed, elapsed - deadline);
    }
}
