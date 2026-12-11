namespace TameMyCerts.Acme.Domain.Administration;

/// <summary>
/// What an <see cref="AdminConditionTracker"/> knows of one condition, from its first occurrence or
/// finding to its end: what a producer builds the condition's events from.
/// </summary>
/// <param name="Condition">The condition's key, spelled as it was first reported.</param>
/// <param name="Scope">What the condition belongs to (<see cref="AdminConditionFact.Scope"/>).</param>
/// <param name="Since">
/// When the condition began, as the event about to be written carries it in its envelope: the first
/// occurrence or finding; under <see cref="AdminConditionCount.SinceLastWritten"/>, the first occurrence
/// no written event counted, or for the clear the <c>Since</c> of the last event written; under
/// <see cref="AdminConditionPolicy.SlidingWindow"/>, the first occurrence after the last clear; under
/// <see cref="AdminConditionPolicy.ClearOnAbsenceSince"/>, the one the finding reported, or for the
/// clear the one its <see cref="AdminConditionCount"/> names.
/// </param>
/// <param name="Occurrences">
/// How many occurrences the event counts: every one since the condition began; under
/// <see cref="AdminConditionCount.SinceLastWritten"/>, those no written event counted; under
/// <see cref="AdminConditionPolicy.SlidingWindow"/>, those in the window.
/// </param>
/// <param name="Distinct">
/// Under <see cref="AdminConditionPolicy.SlidingWindow"/>, how many distinct
/// <see cref="AdminConditionFact.CountedBy"/> the occurrences in the window have; zero otherwise.
/// </param>
/// <param name="SampleIds">
/// The samples the occurrences were counted from, in order: the first ones of the condition, or under
/// <see cref="AdminConditionPolicy.SlidingWindow"/> the first one of each distinct
/// <see cref="AdminConditionFact.CountedBy"/> in the window. The envelope carries at most
/// <see cref="AdminEventEnvelope.MaximumSampleIds"/> of them.
/// </param>
/// <param name="Raised">Whether the condition has been raised and not cleared since.</param>
public sealed record AdminConditionEpisode(
    string Condition,
    string Scope,
    DateTimeOffset Since,
    int Occurrences,
    int Distinct,
    IReadOnlyList<string> SampleIds,
    bool Raised);
