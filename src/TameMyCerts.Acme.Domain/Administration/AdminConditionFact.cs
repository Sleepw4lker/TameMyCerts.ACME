namespace TameMyCerts.Acme.Domain.Administration;

/// <summary>
/// Which condition a producer reports to its <see cref="AdminConditionTracker"/>, and what the
/// tracker keeps of one occurrence of it.
/// </summary>
/// <param name="Condition">
/// The condition's key (<see cref="AdminEventDefinition.ConditionKey"/>), as permanent as an event's
/// field names, since a collector pairs events by it.
/// </param>
public sealed record AdminConditionFact(string Condition)
{
    /// <summary>
    /// What the condition belongs to, such as an Account, whose conditions
    /// <see cref="AdminConditionTracker.EpisodesOf"/> lists and <see cref="AdminConditionTracker.AbsentScope"/>
    /// ends together; the condition itself unless set.
    /// </summary>
    public string Scope { get; init; } = Condition;

    /// <summary>
    /// The identifier of an Account, Order or Authorization this occurrence was counted from, which
    /// <see cref="AdminConditionEpisode.SampleIds"/> offers the event; null when there is none.
    /// </summary>
    public string? SampleId { get; init; }

    /// <summary>
    /// Who or what this occurrence counts for under <see cref="AdminConditionPolicy.SlidingWindow"/>,
    /// such as the Account denied, of which <see cref="AdminConditionEpisode.Distinct"/> counts the
    /// distinct ones; null when the policy is another.
    /// </summary>
    public string? CountedBy { get; init; }

    /// <summary>
    /// When the producer measured that the condition began. Every finding carries it under
    /// <see cref="AdminConditionPolicy.ClearOnAbsenceSince"/>, and each raise carries it as its
    /// <c>Since</c>. Under <see cref="AdminConditionPolicy.ClearOnAbsence"/> it may date a condition
    /// this finding begins, by the producer's own reckoning rather than the tracker's reading of its
    /// clock, and a condition already known keeps its beginning. Null under every other policy.
    /// </summary>
    public DateTimeOffset? Since { get; init; }
}
