namespace TameMyCerts.Acme.Domain.Ports;

/// <summary>Refreshes that could not read Active Directory, one after the other.</summary>
/// <param name="Reason">Why the last of them could not.</param>
/// <param name="Since">When the first of them was tried.</param>
public sealed record DiscoveryRefreshFailure(string Reason, DateTimeOffset Since);
