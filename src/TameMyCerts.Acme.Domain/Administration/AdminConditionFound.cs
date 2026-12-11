namespace TameMyCerts.Acme.Domain.Administration;

/// <summary>
/// One condition a measurement found present, for <see cref="AdminConditionTracker.Measured"/>: the
/// fact, and how to describe its events.
/// </summary>
/// <param name="Fact">The condition found.</param>
/// <param name="Raising">Describes the condition's event now.</param>
/// <param name="Clearing">Describes the event that clears it once a later measurement no longer finds it.</param>
public sealed record AdminConditionFound(
    AdminConditionFact Fact,
    Func<AdminConditionEpisode, AdminConditionEvent?> Raising,
    Func<AdminConditionEpisode, AdminConditionEvent> Clearing);
