using TameMyCerts.Acme.Domain.Auditing;

namespace TameMyCerts.Acme.Domain.Administration;

/// <summary>
/// Reports an exception nothing handled, in a request or a Validation attempt, as Admin Event
/// <see cref="AdminEvents.UnhandledExceptionsThrown"/>: a defect, whose remedy is to report it with
/// the correlation ID the event carries; and clears it with
/// <see cref="AdminEvents.UnhandledExceptionsSubsided"/> once <see cref="QuietPeriod"/> passes without
/// another exception of its type (ADR 0009).
/// </summary>
/// <remarks>
/// <para>
/// One condition per exception type, so that an anonymous caller who finds a way to make a request
/// fail cannot fill the channel: the flood control writes a type when it is first seen and again
/// only after its repeat interval, a day, however often it recurs. Each event counts the
/// occurrences of its type that no event written before it counted, from <c>Since</c>, the first of
/// them, and carries the correlation ID of the latest. The flood control's own daily repeat writes
/// the latest of these events as well; the reporter's <see cref="AdminConditionTracker"/> counts
/// <see cref="AdminConditionCount.SinceLastWritten"/>, so that every write, the repeat's included,
/// starts a new count and no occurrence is counted twice.
/// </para>
/// <para>
/// No measurement can show that a defect is gone, but a day without it says it is not recurring:
/// the condition trackers' tick (<see cref="AdminConditionTrackers.Tick"/>) clears such a type once
/// a background cycle, before the flood control's flush, so that the cycle that clears a type does
/// not also repeat it. The clear carries the <c>Since</c> of the last event written for the type,
/// and the occurrences none counted.
/// </para>
/// <para>
/// The counts are kept in memory, one per exception type the code can throw, so they are bounded
/// by the code rather than by the callers.
/// </para>
/// </remarks>
public sealed class UnhandledExceptionReporter
{
    /// <summary>The <see cref="AdminFieldNames.Operation"/> of a request answered 500 <c>serverInternal</c>.</summary>
    public const string RequestOperation = "request";

    /// <summary>The <see cref="AdminFieldNames.Operation"/> of a Validation attempt, or the validator it ran, that threw.</summary>
    public const string ValidationOperation = "validation";

    /// <summary>How long a type goes without another exception before its condition clears.</summary>
    public static readonly TimeSpan QuietPeriod = TimeSpan.FromHours(24);

    private readonly AdminConditionTracker _tracker;

    /// <summary>Creates the reporter; one for the process.</summary>
    /// <param name="conditions">Keeps each exception type's condition, its counts and its quiet period.</param>
    public UnhandledExceptionReporter(AdminConditionTrackers conditions)
    {
        _tracker = conditions.Track(
            AdminConditionPolicy.ClearAfterQuietPeriod(QuietPeriod, AdminConditionCount.SinceLastWritten),
            StringComparer.Ordinal,
            AdminEvents.UnhandledExceptionsThrown);
    }

    /// <summary>The condition key of an exception type.</summary>
    public static string ConditionOf(string exceptionType) => AdminEventDefinition.ConditionKey(nameof(AdminEvents.UnhandledExceptionsThrown), exceptionType);

    /// <summary>
    /// Counts one exception nothing handled, and hands its type's event to the flood control, which
    /// writes it when it is due. Never throws.
    /// </summary>
    /// <param name="exception">What was thrown.</param>
    /// <param name="operation"><see cref="RequestOperation"/> or <see cref="ValidationOperation"/>.</param>
    /// <param name="correlationId">The correlation ID of the request or attempt, which finds the exception in the Diagnostic Log.</param>
    public void Report(Exception exception, string operation, string correlationId)
    {
        ArgumentNullException.ThrowIfNull(exception);

        string exceptionType = exception.GetType().ToString();

        _tracker.Occurred(
            new AdminConditionFact(ConditionOf(exceptionType)),
            episode => new AdminConditionEvent(
                AdminEvents.UnhandledExceptionsThrown,
                correlationId,
                [],
                [exceptionType, operation, AdminFieldValues.Number(episode.Occurrences)]),
            episode => new AdminConditionEvent(
                AdminEvents.UnhandledExceptionsSubsided,
                CorrelationContext.None,
                [],
                [exceptionType, AdminFieldValues.Number(episode.Occurrences)]));
    }
}
