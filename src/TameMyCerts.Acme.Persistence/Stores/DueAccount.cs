namespace TameMyCerts.Acme.Persistence.Stores;

/// <summary>An Account with at least one Challenge due for an attempt.</summary>
/// <param name="AccountId">The Account.</param>
/// <param name="OldestDueAtUtc">When the Account's longest-waiting due Challenge fell due.</param>
public sealed record DueAccount(string AccountId, DateTime OldestDueAtUtc);
