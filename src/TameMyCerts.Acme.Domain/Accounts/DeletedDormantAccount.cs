namespace TameMyCerts.Acme.Domain.Accounts;

/// <summary>
/// What is kept of a Dormant Account once the retention sweep has deleted it: enough to write the
/// Audit Event, and nothing else.
/// </summary>
/// <param name="Id">The Account's opaque identifier, which is never served or issued again.</param>
/// <param name="Thumbprint">The RFC 7638 thumbprint of the Account's key at the time.</param>
/// <param name="CreatedAtUtc">When the Account was registered.</param>
/// <param name="LastSeenAtUtc">When its key last signed a request that verified.</param>
public sealed record DeletedDormantAccount(string Id, string Thumbprint, DateTime CreatedAtUtc, DateTime LastSeenAtUtc);
