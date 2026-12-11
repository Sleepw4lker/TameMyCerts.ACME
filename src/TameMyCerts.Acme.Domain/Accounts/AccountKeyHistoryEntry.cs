namespace TameMyCerts.Acme.Domain.Accounts;

/// <summary>
/// One key an Account has been, and when it became so: the Account Key History is these, one per
/// registration or key change. A thumbprint can appear more than once for an Account that rolled
/// back to a key it had before.
/// </summary>
public sealed class AccountKeyHistoryEntry
{
    /// <summary>Only the store assigns it; it exists to key the row.</summary>
    public long Id { get; init; }

    /// <summary>The identifier of the Account the key belongs to.</summary>
    public required string AccountId { get; init; }

    /// <summary>The RFC 7638 thumbprint of the key.</summary>
    public required string Thumbprint { get; init; }

    /// <summary>When the key took effect: the Account's registration, or the key change that made it the Account's key.</summary>
    public required DateTime EffectiveAtUtc { get; init; }
}
