namespace TameMyCerts.Acme.Validation;

/// <summary>What one measurement of the Validation queue found.</summary>
/// <param name="MeasuredAt">When it was taken.</param>
/// <param name="Threshold">How long a Challenge may be due before it counts as overdue: the sum of the retry delays plus the background interval.</param>
/// <param name="OverdueChallenges">How many Challenges were due for longer than <paramref name="Threshold"/>; zero when the queue could not be read.</param>
/// <param name="OldestDueAt">When the oldest of them fell due; null when none is overdue.</param>
/// <param name="QueueUnreadableSince">Since when the queue could not be read, when that had lasted longer than <paramref name="Threshold"/>; null otherwise.</param>
/// <param name="QueueFailure">Why it could not be read, alongside <paramref name="QueueUnreadableSince"/>.</param>
public sealed record ValidationEngineMeasurement(
    DateTimeOffset MeasuredAt,
    TimeSpan Threshold,
    int OverdueChallenges,
    DateTimeOffset? OldestDueAt,
    DateTimeOffset? QueueUnreadableSince,
    string? QueueFailure)
{
    /// <summary>The engine's state as the Readiness Report names it: <c>running</c>, <c>stalled</c> or <c>queueUnreadable</c>.</summary>
    public string State => QueueUnreadableSince is not null
        ? ValidationEngineStates.QueueUnreadable
        : OverdueChallenges > 0
            ? ValidationEngineStates.Stalled
            : ValidationEngineStates.Running;
}
