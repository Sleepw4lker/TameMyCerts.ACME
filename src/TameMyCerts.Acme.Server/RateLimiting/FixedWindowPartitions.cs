namespace TameMyCerts.Acme.Server.RateLimiting;

/// <summary>
/// The fixed windows of one limit, one per partition key, timed by the injected clock: what each
/// window has spent and when it ends, so that every refusal says exactly how long is left in it,
/// which is when the request may succeed again (RFC 8555 §6.6).
/// </summary>
/// <remarks>
/// <para>
/// A partition's window opens with the first request that reaches it and lasts the configured
/// <see cref="RateLimitPolicyOptions.Window"/>. The first request at or after its end opens the next
/// window, with every permit back; until then, a request that does not fit is refused and told the
/// time left. There is no queue and no timer: a window is judged against the clock when it is asked,
/// so nothing replenishes in the background. The clock is the monotonic timestamp of the
/// <see cref="TimeProvider"/>, so that a change of the wall clock neither stretches nor ends a window.
/// </para>
/// <para>
/// A window keeps only when it opened and how many permits it has taken. Every request judges it
/// against the policy in force now: it ends at its opening plus the current
/// <see cref="RateLimitPolicyOptions.Window"/>, and is spent once it has taken the current
/// <see cref="RateLimitPolicyOptions.PermitLimit"/>. A reload of the configuration therefore reaches
/// every open window at once and resets none (ADR 0049): a lower limit refuses a client already over
/// it, a higher one grants at once, a shorter window may end an open one, and a longer one extends it.
/// </para>
/// <para>
/// One lock guards every window of the limit, and each decision judges by one reading of the
/// policy, so requests in flight together on one partition are never granted more than the permit
/// limit of a window, or the larger of the two when a reload changes it meanwhile. Windows that have ended are evicted by
/// a sweep that runs, when a permit is asked for, once the current window has passed since the last
/// sweep, and judges every window against the current window too. So what is held is bounded by the
/// partitions asked in the last two windows, each one key and two numbers.
/// </para>
/// </remarks>
public sealed class FixedWindowPartitions : IDisposable
{
    private readonly TimeProvider _clock;
    private readonly Func<RateLimitPolicyOptions?> _policy;
    private readonly Lock _gate = new();
    private readonly Dictionary<string, Window> _windows = new(StringComparer.Ordinal);
    private long _lastSweep;
    private bool _disposed;

    /// <summary>Holds no window until one is asked for.</summary>
    /// <param name="clock">What times every window.</param>
    /// <param name="policy">The limit as configuration has it now, or null while limiting is switched off.</param>
    public FixedWindowPartitions(TimeProvider clock, Func<RateLimitPolicyOptions?> policy)
    {
        ArgumentNullException.ThrowIfNull(clock);
        ArgumentNullException.ThrowIfNull(policy);

        _clock = clock;
        _policy = policy;
        _lastSweep = clock.GetTimestamp();
    }

    /// <summary>How many partitions hold a window, an ended one included until the next sweep.</summary>
    /// <remarks>
    /// Read only by the tests, which see eviction through it. It is public because the ACME Server
    /// grants its test project no access to internals.
    /// </remarks>
    public int Count
    {
        get
        {
            lock (_gate)
            {
                return _windows.Count;
            }
        }
    }

    /// <summary>
    /// Takes permits from the partition's window, all or none: true when they were there, or false
    /// with how long is left in the window, which takes nothing.
    /// </summary>
    /// <param name="partitionKey">What the limit is counted against.</param>
    /// <param name="permitCount">How many permits the work takes at once; at least one.</param>
    /// <param name="timeLeft">How long until the window ends, when refused; zero otherwise.</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="permitCount"/> is zero or negative.</exception>
    public bool TryAcquire(string partitionKey, int permitCount, out TimeSpan timeLeft)
    {
        // A negative count would give permits back and zero would open a window spending nothing.
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(permitCount);

        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            timeLeft = TimeSpan.Zero;

            // One reading of the policy per decision, with what the window has taken updated under
            // the lock: that is what holds a window to the larger of the old and the new permit
            // limit when a reload races the requests.
            if (_policy() is not { } policy)
            {
                return true;
            }

            long now = _clock.GetTimestamp();
            SweepIfDue(now, policy.Window);

            if (!_windows.TryGetValue(partitionKey, out Window? window) || window.HasEndedAt(now, policy.Window, _clock))
            {
                window = new Window(now);
                _windows[partitionKey] = window;
            }

            // What is left is negative when a reload has lowered the limit below what the window took.
            if (permitCount <= policy.PermitLimit - window.Taken)
            {
                window.Taken += permitCount;

                return true;
            }

            timeLeft = window.TimeLeftAt(now, policy.Window, _clock);

            return false;
        }
    }

    /// <summary>
    /// Whether the partition's window has no permit left, without taking one or opening a window:
    /// true with how long is left in it, or false.
    /// </summary>
    /// <param name="partitionKey">What the limit is counted against.</param>
    /// <param name="timeLeft">How long until the window ends, when it is spent; zero otherwise.</param>
    public bool IsSpent(string partitionKey, out TimeSpan timeLeft)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            timeLeft = TimeSpan.Zero;
            long now = _clock.GetTimestamp();

            if (_policy() is not { } policy
                || !_windows.TryGetValue(partitionKey, out Window? window)
                || window.HasEndedAt(now, policy.Window, _clock)
                || window.Taken < policy.PermitLimit)
            {
                return false;
            }

            timeLeft = window.TimeLeftAt(now, policy.Window, _clock);

            return true;
        }
    }

    /// <summary>Drops every window and refuses to be asked again.</summary>
    public void Dispose()
    {
        lock (_gate)
        {
            _disposed = true;
            _windows.Clear();
        }
    }

    // Both the interval and what has ended follow the current window: a shorter one brings the
    // next sweep forward and ends more windows, so none is stranded, and a longer one defers both,
    // so no window it extended is evicted while still open.
    private void SweepIfDue(long now, TimeSpan window)
    {
        if (_clock.GetElapsedTime(_lastSweep, now) < window)
        {
            return;
        }

        _lastSweep = now;

        // Removing while enumerating is allowed for Dictionary since .NET Core 3.0.
        foreach ((string partitionKey, Window held) in _windows)
        {
            if (held.HasEndedAt(now, window, _clock))
            {
                _windows.Remove(partitionKey);
            }
        }
    }

    /// <summary>
    /// One partition's window: when it opened and the permits it has taken. How long it lasts and
    /// how many permits it holds are the policy's, read afresh by every request.
    /// </summary>
    private sealed class Window(long openedAt)
    {
        public int Taken { get; set; }

        public bool HasEndedAt(long now, TimeSpan length, TimeProvider clock) => clock.GetElapsedTime(openedAt, now) >= length;

        public TimeSpan TimeLeftAt(long now, TimeSpan length, TimeProvider clock) => length - clock.GetElapsedTime(openedAt, now);
    }
}
