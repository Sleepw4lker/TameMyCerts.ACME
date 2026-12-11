using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Composition;
using TameMyCerts.Acme.Validation;

namespace TameMyCerts.Acme.Server.Health;

/// <summary>
/// Measures the Validation queue from outside the Validation engine's loop, and writes Admin
/// Events 6420 to 6422 for what it finds (ADR 0009, ADR 0028).
/// </summary>
/// <remarks>
/// <para>
/// A Challenge is due again at most the longest retry delay after its last attempt, and the
/// engine looks at its queue at least once a background interval. So a Challenge due for longer
/// than the sum of the retry delays plus the interval is one the engine is not attempting, whatever
/// stopped it: a hung loop, every worker held, or a process that was not running. The engine
/// cannot say so itself, so the background cycle measures it, and the ACME Server measures it once
/// more as it starts, before the engine has taken anything from the queue, since a stall that
/// lasted as long as the process was down can be seen only then.
/// </para>
/// <para>
/// A queue that cannot be read for longer than the same threshold is the other way the engine
/// stalls; a read that failed once, a deadlock say, is made good by the next and is not reported.
/// Either condition degrades the Readiness Report's <c>validation</c> member while it lasts.
/// </para>
/// </remarks>
public sealed class ValidationEngineCheck(
    IServiceScopeFactory scopes,
    ValidationEngineMonitor monitor,
    AdminConditionTrackers conditions,
    IOptionsMonitor<ValidationOptions> validation,
    IOptions<BackgroundCycleOptions> background,
    CorrelationContext correlation,
    TimeProvider clock)
{
    /// <summary>The key of the condition, whichever of its two events describes it.</summary>
    public const string Condition = "ValidationEngineStalled";

    private readonly AdminConditionTracker _conditions = conditions.Track(
        AdminConditionPolicy.ClearOnAbsenceSince(AdminConditionCount.SinceReportedOnceWritten),
        StringComparer.Ordinal,
        AdminEvents.ValidationQueueUnreadable,
        AdminEvents.ValidationChallengesOverdue);

    /// <summary>
    /// How long a Challenge may be due before it is overdue: the sum of the retry delays plus the
    /// background interval, read afresh each time, so that a reloaded retry schedule applies at once.
    /// </summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage(
        "Usage",
        "CA1806:Do not ignore method results",
        Justification = "The options pipeline refuses a schedule that does not parse, at the start and on every reload; were one to arrive, no delays is the shortest threshold, reported sooner rather than never.")]
    public TimeSpan Threshold
    {
        get
        {
            // The options pipeline refuses a schedule that does not parse, so this always reads one.
            ValidationOptions.TryParseRetryDelays(validation.CurrentValue.RetryDelays, out IReadOnlyList<TimeSpan> delays, out _);

            return delays.Aggregate(background.Value.Interval, (sum, delay) => sum + delay);
        }
    }

    /// <summary>
    /// Takes one measurement, records it for the Readiness Report and raises or clears the
    /// condition. A queue that cannot be read is part of the verdict, not a failure of this call.
    /// </summary>
    public async Task MeasureAsync(CancellationToken cancellationToken)
    {
        DateTimeOffset now = clock.GetUtcNow();
        TimeSpan threshold = Threshold;
        OverdueChallenges overdue;
        bool measured = true;

        try
        {
            await using AsyncServiceScope scope = scopes.CreateAsyncScope();

            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            overdue = await scope.ServiceProvider.GetRequiredService<ChallengeStore>()
                .OverdueAsync((now - threshold).UtcDateTime, AdminEventEnvelope.MaximumSampleIds, cancellationToken)
                .ConfigureAwait(false);
            monitor.QueueRead();
        }
        catch (Exception exception) when (!cancellationToken.IsCancellationRequested)
        {
            monitor.QueueReadFailed(now, exception.Message);
            overdue = new OverdueChallenges(0, OldestDueAtUtc: null, []);
            measured = false;
        }

        DateTimeOffset? unreadableSince = monitor.QueueUnreadableSince is DateTimeOffset since && now - since > threshold ? since : null;
        DateTimeOffset? oldestDueAt = overdue.OldestDueAtUtc is DateTime oldest ? new DateTimeOffset(oldest, TimeSpan.Zero) : null;
        ValidationEngineMeasurement measurement = new(
            now,
            threshold,
            overdue.Count,
            oldestDueAt,
            unreadableSince,
            unreadableSince is null ? null : monitor.LastQueueFailure);

        monitor.Record(measurement);

        // A failed read that is not yet a stall of its own measured nothing, so it neither raises
        // nor clears the condition: an active 6420 is not ended by it.
        if (measured || unreadableSince is not null)
        {
            Report(measurement, overdue.SampleAuthorizationIds);
        }
    }

    private void Report(ValidationEngineMeasurement measurement, IReadOnlyList<string> samples)
    {
        string correlationId = correlation.Current;
        string thresholdSeconds = AdminFieldValues.Seconds(measurement.Threshold);

        AdminConditionEvent resumed = new(AdminEvents.ValidationResumed, correlationId, [], []);

        if (measurement.QueueUnreadableSince is DateTimeOffset unreadableSince)
        {
            _conditions.Present(
                new AdminConditionFact(Condition) { Since = unreadableSince },
                _ => new AdminConditionEvent(AdminEvents.ValidationQueueUnreadable, correlationId, [], [measurement.QueueFailure!, thresholdSeconds]),
                _ => resumed);
        }
        else if (measurement.OldestDueAt is DateTimeOffset oldestDueAt)
        {
            _conditions.Present(
                new AdminConditionFact(Condition) { Since = oldestDueAt },
                _ => new AdminConditionEvent(
                    AdminEvents.ValidationChallengesOverdue,
                    correlationId,
                    samples,
                    [AdminFieldValues.Number(measurement.OverdueChallenges), thresholdSeconds]),
                _ => resumed);
        }
        else
        {
            _conditions.Absent(Condition, _ => resumed);
        }
    }
}
