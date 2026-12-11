using System.Security.Cryptography;
using System.Text;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.Capacity;
using TameMyCerts.Acme.Server.Composition;

namespace TameMyCerts.Acme.Server.Administration;

/// <summary>
/// Measures, every background cycle, the conditions of the ACME Server's own machinery that an
/// administrator must act on: the audit sink, the Diagnostic Log, work units that keep failing and
/// settings edits that were rejected. Reports them to the flood control, which writes their Admin
/// Events (ADR 0009).
/// </summary>
/// <remarks>
/// <para>
/// Each condition is read from what the ACME Server already records for the Readiness Report, so the
/// two never disagree. The audit sink is judged together with the channel's registration: a
/// provider or channel that is not registered at all silences the Admin channel too, so that case is
/// left to the Readiness Report and the Diagnostic Log, where it is said (ADR 0009).
/// </para>
/// <para>
/// A work unit failing while the database is unreachable is not reported: one outage would
/// otherwise write one event per unit that needs the database, beside the one that names it. A unit
/// reported before the outage stays reported, and one still failing once the database is back is
/// reported then.
/// </para>
/// <para>
/// A rejected settings edit is one condition per section and set of failures, so that a different
/// failure in a section already rejected is written as well; the one it replaces is cleared.
/// </para>
/// </remarks>
public sealed class ServiceConditionsWorkUnit : IBackgroundWorkUnit
{
    private readonly LoggingHealth _logging;
    private readonly IAuditChannelRegistration _registration;
    private readonly WorkUnitHealth _workUnits;
    private readonly ConfigurationReloadJudge _configuration;
    private readonly AdminEventFloodControl _floodControl;
    private readonly CorrelationContext _correlation;
    private readonly TimeProvider _clock;

    private readonly AdminConditionTracker _auditSink;
    private readonly AdminConditionTracker _diagnosticLog;
    private readonly AdminConditionTracker _failingUnits;
    private readonly AdminConditionTracker _rejectedSettings;

    // The audit sink's failure count when its condition began, which its clear counts from.
    private long _auditFailuresBefore;
    private long _auditFailuresSeen;

    /// <summary>Creates the unit; one for the process.</summary>
    public ServiceConditionsWorkUnit(
        LoggingHealth logging,
        IAuditChannelRegistration registration,
        WorkUnitHealth workUnits,
        ConfigurationReloadJudge configuration,
        AdminEventFloodControl floodControl,
        AdminConditionTrackers conditions,
        CorrelationContext correlation,
        TimeProvider clock)
    {
        _logging = logging;
        _registration = registration;
        _workUnits = workUnits;
        _configuration = configuration;
        _floodControl = floodControl;
        _correlation = correlation;
        _clock = clock;

        // A failing unit and a rejected edit each know when they began; the others began when first found.
        var reported = AdminConditionPolicy.ClearOnAbsenceSince(AdminConditionCount.SinceReported);

        _auditSink = conditions.Track(AdminConditionPolicy.ClearOnAbsence, StringComparer.Ordinal, AdminEvents.AuditEventsNotWritten);
        _diagnosticLog = conditions.Track(AdminConditionPolicy.ClearOnAbsence, StringComparer.Ordinal, AdminEvents.DiagnosticLogNotWritten);
        _failingUnits = conditions.Track(reported, StringComparer.Ordinal, AdminEvents.WorkUnitFailing);
        _rejectedSettings = conditions.Track(reported, StringComparer.Ordinal, AdminEvents.SettingsReloadRejected);
    }

    /// <inheritdoc/>
    public string Name => "Admin Event service conditions";

    /// <inheritdoc/>
    public Task<BackgroundWorkUnitRun> RunAsync(CancellationToken cancellationToken)
    {
        DateTimeOffset now = _clock.GetUtcNow();

        ObserveAuditSink(now);
        _diagnosticLog.Measured(DiagnosticLogFindings(now));
        _failingUnits.Measured(FailingUnitFindings());
        _rejectedSettings.Measured(RejectedSettingFindings());

        return Task.FromResult(BackgroundWorkUnitRun.Ran);
    }

    private void ObserveAuditSink(DateTimeOffset now)
    {
        AuditChannelRegistrationStatus status;

        try
        {
            status = _registration.Inspect();
        }
        catch (Exception)
        {
            // Nothing can be said of the channel this cycle; what was said stands until the next.
            return;
        }

        long failures = _logging.AuditSink.FailedWrites;
        const string condition = nameof(AdminEvents.AuditEventsNotWritten);
        bool wasPresent = _floodControl.IsActive(condition);

        // Unregistered, nothing can be written to either channel: the Readiness Report says it.
        string? problem = !status.ProviderRegistered || !status.ChannelExists
            ? null
            : !status.ChannelEnabled
                ? status.Describe()
                : _logging.AuditSink.IsDegraded ? _logging.AuditSink.LastFailure : null;

        if (problem is null)
        {
            _auditSink.Measured([]);
            _auditFailuresSeen = failures;

            return;
        }

        if (!wasPresent)
        {
            _auditFailuresBefore = _auditFailuresSeen;
        }

        _auditFailuresSeen = failures;

        string failuresSince = AdminFieldValues.Number(failures - _auditFailuresBefore);

        _auditSink.Measured(
        [
            Found(
                condition,
                now,
                Event(AdminEvents.AuditEventsNotWritten, problem),
                Event(AdminEvents.AuditEventsWrittenAgain, failuresSince)),
        ]);
    }

    private IEnumerable<AdminConditionFound> DiagnosticLogFindings(DateTimeOffset now)
    {
        string? problem = _logging.DiagnosticLogDirectoryProblem
            ?? (_logging.DiagnosticLog.IsDegraded ? _logging.DiagnosticLog.LastFailure : null);

        if (problem is null)
        {
            yield break;
        }

        yield return Found(
            nameof(AdminEvents.DiagnosticLogNotWritten),
            now,
            Event(AdminEvents.DiagnosticLogNotWritten, problem),
            Event(AdminEvents.DiagnosticLogWrittenAgain));
    }

    private IEnumerable<AdminConditionFound> FailingUnitFindings()
    {
        bool databaseUnreachable = _floodControl.IsActive(DatabaseCapacityMonitor.UnreachableCondition);

        foreach (FailingWorkUnit unit in _workUnits.Failing)
        {
            string condition = AdminEventDefinition.ConditionKey(nameof(AdminEvents.WorkUnitFailing), unit.Cycle, unit.WorkUnit);

            if (databaseUnreachable && !_floodControl.IsActive(condition))
            {
                continue;
            }

            yield return Found(
                condition,
                unit.FailingSince,
                Event(
                    AdminEvents.WorkUnitFailing,
                    unit.WorkUnit,
                    unit.Cycle,
                    AdminFieldValues.Number(unit.ConsecutiveFailures),
                    unit.LastFailure),
                Event(AdminEvents.WorkUnitRecovered, unit.WorkUnit, unit.Cycle));
        }
    }

    private IEnumerable<AdminConditionFound> RejectedSettingFindings()
    {
        foreach (ConfigurationRejection rejection in _configuration.Rejected)
        {
            yield return Found(
                AdminEventDefinition.ConditionKey(nameof(AdminEvents.SettingsReloadRejected), rejection.Section, Fingerprint(rejection.Failures)),
                rejection.RejectedAt,
                Event(AdminEvents.SettingsReloadRejected, rejection.Section, string.Join(' ', rejection.Failures)),
                Event(AdminEvents.SettingsReloadRejectionEnded, rejection.Section));
        }
    }

    /// <summary>A condition found present, which began at <paramref name="since"/>, with the events that begin and end it.</summary>
    private static AdminConditionFound Found(string condition, DateTimeOffset since, AdminConditionEvent raising, AdminConditionEvent clearing) =>
        new(new AdminConditionFact(condition) { Since = since }, _ => raising, _ => clearing);

    /// <summary>An event of this run, with its own fields.</summary>
    private AdminConditionEvent Event(AdminEventDefinition definition, params string[] values) =>
        new(definition, _correlation.Current, [], values);

    /// <summary>A short, stable name for a set of failures, so that each distinct set is a condition of its own.</summary>
    private static string Fingerprint(IReadOnlyList<string> failures) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join('\n', failures))), 0, 8);
}
