using System.Collections.Concurrent;

namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>
/// How many calls the ACME Server has in flight to one Certification Authority at once, and how
/// long a caller waits for a free place (ADR 0061).
/// </summary>
/// <remarks>
/// <para>
/// Every call to a Certification Authority occupies a thread-pool thread for its whole round
/// trip: the policy module, the exit modules and the database write all happen inside the
/// submission. A Certification Authority works largely one request at a time, so more calls in
/// flight buy no speed, and a renewal burst, or a Certification Authority that accepts the
/// connection and never answers, would otherwise block as many pool threads as there are
/// finalizes and starve every request that needs no Certification Authority. Callers beyond the
/// limit wait on an asynchronous gate and hold no thread while they do.
/// </para>
/// <para>
/// Submission, retrieval and revocation take a place, with one exception named below; the Connect-Only and Administration Probes
/// do not, since they run one call per Certification Authority per round in the discovery cycle and
/// must still be able to notice a Certification Authority whose every place is held by hung calls.
/// They are bounded by a deadline of their own instead, with at most one call of each outstanding
/// per Certification Authority (<c>CertificationAuthorityReachabilityWorkUnit.CallDeadline</c>).
/// The revocation of a certificate the ACME Server rejected or could not record, which finalize
/// attempts straight after the submission, takes no place either (ADR 0061): a certificate left
/// valid because the Certification Authority was busy is worse than one call over the limit, the
/// same Certification Authority answered the submission moments before, and these calls can never
/// outnumber the submissions that just completed. The revocation a client asks for does take one.
/// A caller that finds no place within <see cref="MaximumWait"/> is told so with
/// <see cref="CertificationAuthorityBusyException"/>. A call already in flight is never abandoned:
/// the wait is for a place, not for an answer.
/// </para>
/// <para>
/// Places are counted per Certification Authority, by its configuration string, in this process:
/// like the rate limits (ADR 0025), a farm of several nodes allows several times the limit.
/// </para>
/// <para>
/// Each place remembers when it was taken, so that a call that has been in flight for far longer
/// than any round trip takes can be told apart from a burst of ordinary ones
/// (<see cref="CallsInFlight"/>, read by the hang check of Admin Event 6060).
/// </para>
/// </remarks>
public sealed class CertificationAuthorityCallLimit(TimeProvider clock)
{
    /// <summary>The calls allowed in flight to one Certification Authority at once.</summary>
    public const int MaximumConcurrentCalls = 4;

    /// <summary>The longest a caller waits for a place before it is told the Certification Authority is busy.</summary>
    public static readonly TimeSpan MaximumWait = TimeSpan.FromSeconds(10);

    private readonly ConcurrentDictionary<string, SemaphoreSlim> _places = new(StringComparer.OrdinalIgnoreCase);

    private readonly Lock _lock = new();

    private readonly List<CallInFlight> _inFlight = [];

    /// <summary>
    /// Every call holding a place now, with the configuration string it is to and when it took the
    /// place, oldest first.
    /// </summary>
    public IReadOnlyList<CallInFlight> CallsInFlight()
    {
        lock (_lock)
        {
            return [.. _inFlight];
        }
    }

    /// <summary>
    /// Waits for a place in the calls to the Certification Authority at <paramref name="configurationString"/>,
    /// and returns the place, which is given back when it is disposed.
    /// </summary>
    /// <exception cref="CertificationAuthorityBusyException">No place became free within <see cref="MaximumWait"/>.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled while waiting.</exception>
    public async Task<IDisposable> EnterAsync(string configurationString, CancellationToken cancellationToken)
    {
        SemaphoreSlim places = _places.GetOrAdd(
            configurationString,
            static _ => new SemaphoreSlim(MaximumConcurrentCalls, MaximumConcurrentCalls));

        // Cancelling the wait takes the caller out of the semaphore's queue, so a caller that gave
        // up can never be handed a place later and keep it for good.
        using CancellationTokenSource timeout = new(MaximumWait, clock);
        using var either = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token, cancellationToken);

        try
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await places.WaitAsync(either.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (timeout.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
        {
            throw new CertificationAuthorityBusyException(
                $"No call to Certification Authority '{configurationString}' became free within {MaximumWait.TotalSeconds:0} seconds; " +
                $"{MaximumConcurrentCalls} are in flight.");
        }

        CallInFlight call = new(configurationString, clock.GetUtcNow(), clock.GetTimestamp());

        lock (_lock)
        {
            _inFlight.Add(call);
        }

        return new Place(this, places, call);
    }

    private void Leave(CallInFlight call)
    {
        lock (_lock)
        {
            _inFlight.Remove(call);
        }
    }

    private sealed class Place(CertificationAuthorityCallLimit limit, SemaphoreSlim places, CallInFlight call) : IDisposable
    {
        public void Dispose()
        {
            limit.Leave(call);
            places.Release();
        }
    }
}
