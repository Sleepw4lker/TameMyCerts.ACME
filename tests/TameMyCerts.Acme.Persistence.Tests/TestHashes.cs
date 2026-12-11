using System.Security.Cryptography;
using System.Text;

namespace TameMyCerts.Acme.Tests;

/// <summary>
/// Hashes for test rows, written the way the domain writes each kind. The database stores a hash as
/// its 32 bytes, so a test row needs a real one where a label like "hash" used to do; the label
/// seeds it, and the same label always gives the same hash. Linked into every suite that stores
/// rows, like <see cref="TestDatabaseConnection"/>.
/// </summary>
public static class TestHashes
{
    /// <summary>A SHA-256 of the label in uppercase hex, as a certificate thumbprint is written.</summary>
    public static string UppercaseHex(string label) => Convert.ToHexString(Of(label));

    /// <summary>A SHA-256 of the label in lowercase hex, as an Identifier set hash or a CSR hash is written.</summary>
    public static string LowercaseHex(string label) => Convert.ToHexStringLower(Of(label));

    /// <summary>A SHA-256 of the label in base64url, as a JWK thumbprint is written (RFC 7638).</summary>
    public static string Base64Url(string label) => System.Buffers.Text.Base64Url.EncodeToString(Of(label));

    private static byte[] Of(string label) => SHA256.HashData(Encoding.UTF8.GetBytes(label));
}
