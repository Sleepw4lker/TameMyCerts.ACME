using System.Security.Cryptography;

namespace TameMyCerts.Acme.Domain;

/// <summary>
/// The identifier in a resource's URL: 128 random bits as lowercase hex.
/// </summary>
/// <remarks>
/// Unguessable, so a URL cannot be enumerated, and of one case, so that the URL a client is handed
/// is the only spelling that finds the resource: both providers compare it ordinally (ADR 0006),
/// as RFC 3986 compares a path. Hex is inside the base64url alphabet RFC 8555 requires of nonces,
/// so the same scheme serves those too, and it is ASCII, one byte a character in the database.
/// </remarks>
public static class OpaqueIdentifier
{
    private const int Bytes = 16;

    /// <summary>How many characters every identifier has: two hex digits a byte.</summary>
    public const int Length = Bytes * 2;

    /// <summary>A fresh identifier, for a new resource's URL or a new nonce.</summary>
    public static string New() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(Bytes));
}
