using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Ports;
using TameMyCerts.Acme.Persistence.Capacity;

namespace TameMyCerts.Acme.Server.Capacity;

/// <summary>
/// The last measurement of the database against its limit (ADR 0021): what the readiness
/// endpoint reports, and what Order and Account creation ask before they write.
/// </summary>
/// <remarks>
/// <para>
/// Held in the process, which ADR 0005 otherwise forbids, for the same reason discovery holds
/// its last known good view: it is a cache of a fact about the shared database that every node
/// re-derives for itself each cycle, not state a client's next request depends on this node
/// remembering. Before the first cycle nothing is known and nothing is refused.
/// </para>
/// <para>
/// A change of level is written to the Diagnostic Log: warning past the threshold, error at the
/// limit, information on the way back down. Passing the threshold from below is Audit Event 5002
/// (Warning) and reaching the limit is 5003 (Error), since at the limit the ACME Server stops
/// issuing; leaving the limit is 5010 (Information), since Order and Account creation resume and
/// an auditor reconstructing the refusals needs to see where they ended. Falling from the limit to
/// the threshold writes 5010 only, not 5002 again. Falling back below the threshold is only a
/// Diagnostic Log line.
/// </para>
/// <para>
/// The time 5010 reports is when this node first measured the limit in this process; a node
/// restarted while the database is full reports its first measurement after the restart.
/// </para>
/// <para>
/// A measurement that fails is the database being unreachable: Audit Event 5011 when the first one
/// fails and 5012 when one succeeds again, so that an outage is in the audit trail with its start
/// and its end. Only the measurement's transitions write them, never a request that failed on the
/// database, so one outage is one pair however many requests it failed.
/// </para>
/// <para>
/// Both conditions are Admin Events as well (ADR 0009): 6201 and 6202 for reachability, and 6203,
/// 6204 and 6205 for the level. Every measurement reports what it found to the flood control, which
/// writes each condition when it begins, escalates and clears.
/// </para>
/// </remarks>
public sealed partial class DatabaseCapacityMonitor
{
    /// <summary>The key of the condition of 6201 and 6202.</summary>
    public const string UnreachableCondition = nameof(AdminEvents.DatabaseCannotBeReached);

    /// <summary>The key of the condition of 6203, 6204 and 6205.</summary>
    public const string CapacityCondition = "DatabaseCapacity";

    private readonly IAuditSink _audit;
    private readonly CorrelationContext _correlation;
    private readonly ILogger<DatabaseCapacityMonitor> _logger;
    private readonly AdminConditionTracker _unreachable;
    private readonly AdminConditionTracker _capacity;
    private readonly Lock _transitions = new();
    private DatabaseCapacity? _current;
    private DatabaseMeasurementFailure? _lastFailure;
    private DateTime _fullSinceUtc;
    private DateTimeOffset? _unreachableSince;

    /// <summary>Creates the monitor; one for the process.</summary>
    /// <param name="audit">Where the transitions' Audit Events go.</param>
    /// <param name="conditions">Keeps the reachability and the level conditions, each measured present or absent.</param>
    /// <param name="correlation">The correlation ID of the measurement that writes an event.</param>
    /// <param name="logger">The Diagnostic Log, for a change of level.</param>
    public DatabaseCapacityMonitor(
        IAuditSink audit,
        AdminConditionTrackers conditions,
        CorrelationContext correlation,
        ILogger<DatabaseCapacityMonitor> logger)
    {
        _audit = audit;
        _correlation = correlation;
        _logger = logger;
        _unreachable = conditions.Track(AdminConditionPolicy.ClearOnAbsence, StringComparer.Ordinal, AdminEvents.DatabaseCannotBeReached);
        _capacity = conditions.Track(
            AdminConditionPolicy.ClearOnAbsence,
            StringComparer.Ordinal,
            AdminEvents.DatabaseNearSizeLimit,
            AdminEvents.DatabaseAtSizeLimit);
    }

    /// <summary>The last measurement, or null before the first cycle has measured.</summary>
    public DatabaseCapacity? Current => Volatile.Read(ref _current);

    /// <summary>
    /// Why the last attempt to measure failed, or null when the last one succeeded. The
    /// measurement is a query against the database, so this is what readiness reports its
    /// reachability from (ADR 0028).
    /// </summary>
    public DatabaseMeasurementFailure? LastFailure => Volatile.Read(ref _lastFailure);

    /// <summary>Whether Order and Account creation are refused now.</summary>
    public bool IsFull => Current?.IsFull is true;

    /// <summary>
    /// Records that the database could not be measured. The last measurement stands — an
    /// administrator reading the readiness report wants both the last known size and the fact
    /// that it is no longer being confirmed.
    /// </summary>
    public void RecordFailure(DateTimeOffset at, string description)
    {
        Volatile.Write(ref _lastFailure, new DatabaseMeasurementFailure(at, description));

        lock (_transitions)
        {
            if (_unreachableSince is null)
            {
                _unreachableSince = at;
                _audit.Write(AuditEvents.DatabaseUnreachableEvent(AuditEnvelope.ForService(_correlation.Current), description));
            }

            _unreachable.Present(
                new AdminConditionFact(UnreachableCondition),
                _ => new AdminConditionEvent(AdminEvents.DatabaseCannotBeReached, _correlation.Current, [], [description]),
                _ => Reachable());
        }
    }

    /// <summary>
    /// Records a successful measurement and clears any earlier failure. A change of level is
    /// announced once, when it happens, in the Diagnostic Log, and as an Audit Event when it passes
    /// the threshold from below, reaches the limit or leaves it.
    /// </summary>
    public void Record(DatabaseCapacity capacity)
    {
        Volatile.Write(ref _lastFailure, null);

        lock (_transitions)
        {
            if (_unreachableSince is DateTimeOffset unreachableSince)
            {
                _unreachableSince = null;
                _audit.Write(AuditEvents.DatabaseReachableEvent(AuditEnvelope.ForService(_correlation.Current), unreachableSince));
                _unreachable.Absent(UnreachableCondition, _ => Reachable());
            }

            ReportLevel(capacity);
        }

        DatabaseCapacity? previous = Interlocked.Exchange(ref _current, capacity);
        DatabaseCapacityLevel before = previous?.Level ?? DatabaseCapacityLevel.Normal;

        if (before == capacity.Level)
        {
            return;
        }

        switch (capacity.Level)
        {
            case DatabaseCapacityLevel.Full:
                _fullSinceUtc = capacity.MeasuredAtUtc;
                Log.LimitReached(_logger, capacity.Size.UsedBytes, capacity.LimitBytes, capacity.Percentage);
                _audit.Write(AuditEvents.DatabaseCapacityFullEvent(
                    AuditEnvelope.ForService(_correlation.Current),
                    capacity.Size.UsedBytes,
                    capacity.LimitBytes,
                    capacity.Percentage));
                break;
            case DatabaseCapacityLevel.Warning when before is DatabaseCapacityLevel.Full:
                Log.BackBelowLimit(_logger, capacity.Size.UsedBytes, capacity.LimitBytes, capacity.Percentage);
                break;
            case DatabaseCapacityLevel.Warning:
                Log.ThresholdPassed(_logger, capacity.Percentage, capacity.Size.UsedBytes, capacity.LimitBytes);
                _audit.Write(AuditEvents.DatabaseCapacityWarningEvent(
                    AuditEnvelope.ForService(_correlation.Current),
                    capacity.Size.UsedBytes,
                    capacity.LimitBytes,
                    capacity.Percentage));
                break;
            default:
                Log.BackBelowThreshold(_logger, capacity.Size.UsedBytes, capacity.LimitBytes, capacity.Percentage);
                break;
        }

        if (before is DatabaseCapacityLevel.Full)
        {
            _audit.Write(AuditEvents.DatabaseCapacityRestoredEvent(
                AuditEnvelope.ForService(_correlation.Current),
                capacity.Size.UsedBytes,
                capacity.LimitBytes,
                capacity.Percentage,
                _fullSinceUtc));
        }
    }

    /// <summary>Reports the level as measured: past the threshold or at the limit is present, below it absent.</summary>
    private void ReportLevel(DatabaseCapacity capacity)
    {
        string[] values =
        [
            AdminFieldValues.Number(capacity.Size.UsedBytes),
            AdminFieldValues.Number(capacity.LimitBytes),
            EventFieldValues.Percentage(capacity.Percentage),
        ];

        if (capacity.Level is DatabaseCapacityLevel.Normal)
        {
            _capacity.Absent(CapacityCondition, _ => BelowThreshold(values));

            return;
        }

        AdminEventDefinition definition = capacity.Level is DatabaseCapacityLevel.Full
            ? AdminEvents.DatabaseAtSizeLimit
            : AdminEvents.DatabaseNearSizeLimit;

        _capacity.Present(
            new AdminConditionFact(CapacityCondition),
            _ => new AdminConditionEvent(definition, _correlation.Current, [], values),
            _ => BelowThreshold(values));
    }

    private AdminConditionEvent Reachable() => new(AdminEvents.DatabaseCanBeReached, _correlation.Current, [], []);

    private AdminConditionEvent BelowThreshold(string[] values) => new(AdminEvents.DatabaseBelowSizeThreshold, _correlation.Current, [], values);

    private static partial class Log
    {
        [LoggerMessage(
            Level = LogLevel.Error,
            Message = "The database has reached its size limit: {UsedBytes} of {LimitBytes} bytes in use ({Percentage:F1}%). " +
                "Order and Account creation are refused until the retention sweep or an administrator frees space; revocation, certificate " +
                "retrieval and renewal information keep working.")]
        public static partial void LimitReached(ILogger logger, long usedBytes, long limitBytes, double percentage);

        [LoggerMessage(
            Level = LogLevel.Warning,
            Message = "The database is at {Percentage:F1}% of its size limit: {UsedBytes} of {LimitBytes} bytes in use. " +
                "At the limit, Order and Account creation will be refused.")]
        public static partial void ThresholdPassed(ILogger logger, double percentage, long usedBytes, long limitBytes);

        [LoggerMessage(
            Level = LogLevel.Information,
            Message = "The database is back below its size limit and still past the warning threshold: {UsedBytes} of {LimitBytes} bytes " +
                "in use ({Percentage:F1}%). Order and Account creation are accepted again.")]
        public static partial void BackBelowLimit(ILogger logger, long usedBytes, long limitBytes, double percentage);

        [LoggerMessage(
            Level = LogLevel.Information,
            Message = "The database is back below the warning threshold: {UsedBytes} of {LimitBytes} bytes in use ({Percentage:F1}%).")]
        public static partial void BackBelowThreshold(ILogger logger, long usedBytes, long limitBytes, double percentage);
    }
}

/// <summary>An attempt to measure the database that did not get an answer.</summary>
/// <param name="At">When it was attempted.</param>
/// <param name="Description">What the database, or the way to it, said.</param>
public sealed record DatabaseMeasurementFailure(DateTimeOffset At, string Description);
