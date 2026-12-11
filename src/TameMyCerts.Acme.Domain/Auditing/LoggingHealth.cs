namespace TameMyCerts.Acme.Domain.Auditing;

/// <summary>
/// How each logging sink last fared: what the readiness endpoint reports for them (ADR 0028),
/// as the outcome of the last real write rather than a probe write, since a probe would pollute
/// the log it checks.
/// </summary>
/// <remarks>
/// A sink that has silently stopped writing is exactly what the readiness endpoint exists to
/// catch (ADR 0009): a failed audit write never fails the operation it describes, so this is the
/// only place the failure becomes visible outside the Diagnostic Log.
/// </remarks>
public sealed class LoggingHealth(TimeProvider clock)
{
    private volatile string? _diagnosticLogDirectoryProblem;

    /// <summary>The Audit Event sink: the Windows Event Log channel in a deployment.</summary>
    public SinkHealth AuditSink { get; } = new(clock);

    /// <summary>The Diagnostic Log's rolling files.</summary>
    public SinkHealth DiagnosticLog { get; } = new(clock);

    /// <summary>
    /// What the startup check found wrong with the directory the Diagnostic Log is written to, or
    /// null when nothing is.
    /// </summary>
    /// <remarks>
    /// Held apart from <see cref="DiagnosticLog"/>, and never cleared by a write, because a file
    /// sink that could not open its file falls back to one that accepts every event and writes it
    /// nowhere: its successes would report the sink healthy for as long as the process lives. The
    /// audit sink needs no equivalent — a channel that is not registered fails every write, and
    /// says so each time.
    /// </remarks>
    public string? DiagnosticLogDirectoryProblem => _diagnosticLogDirectoryProblem;

    /// <summary>Records what the startup check found wrong with the directory. Nothing clears it.</summary>
    public void RecordDirectoryProblem(string problem) => _diagnosticLogDirectoryProblem = problem;

    /// <summary>Whether either sink's last outcome was a failure, or the Diagnostic Log has nowhere to write.</summary>
    public bool IsDegraded => AuditSink.IsDegraded || DiagnosticLog.IsDegraded || DiagnosticLogDirectoryProblem is not null;
}

/// <summary>One sink's last success and last failure.</summary>
public sealed class SinkHealth(TimeProvider clock)
{
    private readonly Lock _lock = new();
    private DateTimeOffset? _lastSucceededAt;
    private DateTimeOffset? _lastFailedAt;
    private string? _lastFailure;
    private long _failedWrites;

    /// <summary>When a write through this sink last succeeded; null when none ever has.</summary>
    public DateTimeOffset? LastSucceededAt
    {
        get
        {
            lock (_lock)
            {
                return _lastSucceededAt;
            }
        }
    }

    /// <summary>When a write through this sink last failed; null when none ever has.</summary>
    public DateTimeOffset? LastFailedAt
    {
        get
        {
            lock (_lock)
            {
                return _lastFailedAt;
            }
        }
    }

    /// <summary>What went wrong the last time, or null when nothing ever has.</summary>
    public string? LastFailure
    {
        get
        {
            lock (_lock)
            {
                return _lastFailure;
            }
        }
    }

    /// <summary>How many failures have been recorded since the ACME Server started.</summary>
    public long FailedWrites
    {
        get
        {
            lock (_lock)
            {
                return _failedWrites;
            }
        }
    }

    /// <summary>
    /// Whether nothing has ever been written through this sink. Not a fault — a write that has
    /// not failed is not a measurement nobody took — but worth saying rather than reporting a
    /// clean sink on no evidence at all.
    /// </summary>
    public bool HasNeverWritten => LastSucceededAt is null && LastFailedAt is null;

    /// <summary>Whether the most recent outcome was a failure. A success afterwards clears it.</summary>
    public bool IsDegraded
    {
        get
        {
            lock (_lock)
            {
                return _lastFailedAt is DateTimeOffset failed && (_lastSucceededAt is not DateTimeOffset succeeded || failed >= succeeded);
            }
        }
    }

    /// <summary>Records that a real write just succeeded, which clears <see cref="IsDegraded"/>.</summary>
    public void RecordSuccess()
    {
        lock (_lock)
        {
            _lastSucceededAt = clock.GetUtcNow();
        }
    }

    /// <summary>Records that a real write just failed, and why.</summary>
    /// <param name="description">What went wrong, as the readiness report will show it.</param>
    public void RecordFailure(string description)
    {
        lock (_lock)
        {
            _lastFailedAt = clock.GetUtcNow();
            _lastFailure = description;
            _failedWrites++;
        }
    }
}
