namespace TameMyCerts.Acme.Persistence.Stores;

/// <summary>The Challenges that fell due before a cutoff and are still waiting for their attempt.</summary>
/// <param name="Count">How many there are.</param>
/// <param name="OldestDueAtUtc">When the one waiting longest fell due; null when there is none.</param>
/// <param name="SampleAuthorizationIds">The Authorizations of the ones waiting longest, at most as many as were asked for.</param>
public sealed record OverdueChallenges(int Count, DateTime? OldestDueAtUtc, IReadOnlyList<string> SampleAuthorizationIds);
