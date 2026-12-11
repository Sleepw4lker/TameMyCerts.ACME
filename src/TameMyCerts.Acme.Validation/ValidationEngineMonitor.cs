namespace TameMyCerts.Acme.Validation;

/// <summary>
/// What is known of the Validation engine from outside its loop: whether its queue could be read
/// when last looked at, and what the last measurement of the queue found. The engine records its
/// reads here; the background cycle measures the queue and records the verdict; the Readiness
/// Report reads it (ADR 0028).
/// </summary>
/// <remarks>
/// The engine cannot report its own stall, since a stalled loop reports nothing. So the verdict
/// is taken from the queue, by another loop: Challenges due long ago and still due are what a
/// stalled engine leaves behind, whatever stalled it. Held in memory, per node.
/// </remarks>
public sealed class ValidationEngineMonitor
{
    private readonly Lock _lock = new();
    private DateTimeOffset? _unreadableSince;
    private string? _lastQueueFailure;
    private ValidationEngineMeasurement? _current;

    /// <summary>Since when every read of the queue has failed; null while the last one succeeded.</summary>
    public DateTimeOffset? QueueUnreadableSince
    {
        get
        {
            lock (_lock)
            {
                return _unreadableSince;
            }
        }
    }

    /// <summary>Why the last read of the queue failed, while <see cref="QueueUnreadableSince"/> is set.</summary>
    public string? LastQueueFailure
    {
        get
        {
            lock (_lock)
            {
                return _lastQueueFailure;
            }
        }
    }

    /// <summary>The last measurement of the queue; null until the first.</summary>
    public ValidationEngineMeasurement? Current
    {
        get
        {
            lock (_lock)
            {
                return _current;
            }
        }
    }

    /// <summary>Records that the queue was read.</summary>
    public void QueueRead()
    {
        lock (_lock)
        {
            _unreadableSince = null;
            _lastQueueFailure = null;
        }
    }

    /// <summary>
    /// Records that a read of the queue failed, keeping the time the first of a run of failures
    /// happened. A failure earlier than that time means the clock was set back, by a snapshot
    /// restore or by hand: the queue has been unreadable at least since this failure, so the run
    /// is measured from it, rather than from a time the clock has left behind.
    /// </summary>
    public void QueueReadFailed(DateTimeOffset at, string reason)
    {
        lock (_lock)
        {
            // Stryker disable once Equality: a failure at the very time kept keeps that time either way
            if (_unreadableSince is not DateTimeOffset since || at < since)
            {
                _unreadableSince = at;
            }

            _lastQueueFailure = reason;
        }
    }

    /// <summary>Records the verdict of a measurement of the queue.</summary>
    public void Record(ValidationEngineMeasurement measurement)
    {
        lock (_lock)
        {
            _current = measurement;
        }
    }
}
