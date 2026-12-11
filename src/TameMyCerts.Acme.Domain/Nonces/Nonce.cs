namespace TameMyCerts.Acme.Domain.Nonces;

/// <summary>
/// One anti-replay value handed to a client, good for a single request within its lifetime.
/// Database-backed (ADR 0005), so a nonce issued by one node is honoured by any other.
/// </summary>
public sealed class Nonce
{
    /// <summary>Retention derived from purpose: a client uses a nonce within seconds, or never.</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromHours(1);

    /// <summary>The value handed out in a <c>Replay-Nonce</c> header and expected back in a JWS's <c>nonce</c>.</summary>
    public required string Value { get; init; }

    /// <summary>When the nonce stops being honoured, <see cref="Lifetime"/> after it was handed out.</summary>
    public required DateTime ExpiresAtUtc { get; init; }
}
