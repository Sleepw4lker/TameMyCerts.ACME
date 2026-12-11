using System.Security.Cryptography;
using System.Text;

namespace TameMyCerts.Acme.Validation;

/// <summary>The key authorization of RFC 8555 §8.1: the token bound to the Account key's thumbprint.</summary>
public static class KeyAuthorization
{
    /// <summary>The key authorization a Challenge expects to find published.</summary>
    /// <param name="token">The Challenge's token.</param>
    /// <param name="accountKeyThumbprint">The JWK thumbprint (RFC 7638) of the Account's key, base64url.</param>
    public static string For(string token, string accountKeyThumbprint) => token + "." + accountKeyThumbprint;

    /// <summary>The SHA-256 digest of a key authorization's ASCII bytes, which dns-01 (RFC 8555 §8.4) and tls-alpn-01 (RFC 8737 §3) publish.</summary>
    /// <param name="keyAuthorization">The key authorization, as <see cref="For"/> builds it.</param>
    public static byte[] Digest(string keyAuthorization) => SHA256.HashData(Encoding.ASCII.GetBytes(keyAuthorization));
}
