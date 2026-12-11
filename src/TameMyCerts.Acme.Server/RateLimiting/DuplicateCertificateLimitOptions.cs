namespace TameMyCerts.Acme.Server.RateLimiting;

/// <summary>
/// How many certificates may be issued for exactly the same set of Identifiers in a window, across
/// every Account (ADR 0076).
/// </summary>
/// <remarks>
/// Unlike the other limits this one is counted from the Issuance Records in the database, not in
/// process memory, so it holds across the nodes of a farm and survives a recycle of the
/// application pool. The window slides: each certificate stops counting <see cref="Window"/> after
/// it was issued, so the allowance comes back one certificate at a time.
/// </remarks>
public sealed class DuplicateCertificateLimitOptions
{
    /// <summary>
    /// How many certificates may be issued for one set of Identifiers in a window: five by default,
    /// as Let's Encrypt allows. Zero switches the limit off.
    /// </summary>
    public int Count { get; set; } = 5;

    /// <summary>How far back certificates are counted: seven days by default, as Let's Encrypt counts.</summary>
    public TimeSpan Window { get; set; } = TimeSpan.FromDays(7);
}
