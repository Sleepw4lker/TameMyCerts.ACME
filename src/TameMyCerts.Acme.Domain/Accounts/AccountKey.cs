using System.Buffers.Text;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace TameMyCerts.Acme.Domain.Accounts;

/// <summary>
/// The public key an Account is: parsed from a JWK, identified by its RFC 7638 thumbprint, and able
/// to verify a JWS signed with the private half.
/// </summary>
/// <remarks>
/// <para>
/// The thumbprint is what keys an Account, so it has to be the same however a client chose to
/// encode its key. RFC 7518 wants RSA <c>n</c> and <c>e</c> as minimal big-endian integers with no
/// leading zero octets, and EC <c>x</c> and <c>y</c> as fixed-length coordinates that keep theirs.
/// So the key is canonicalised before it is hashed: additional leading zero octets are stripped
/// from every value, and EC coordinates are then padded back to the curve's length. Stripping them
/// from EC coordinates too — the natural thing to do with a big integer — changes the thumbprint of
/// roughly one ES256 key in 256 and half of all ES512 keys, so those clients would be told their
/// Account does not exist, intermittently and without anything to reproduce it with.
/// </para>
/// <para>
/// The canonical JWK is also what is stored, so a stored key parses back to the same thumbprint.
/// </para>
/// <para>
/// Each JWK key type (<c>kty</c>) is one <see cref="JwkPublicKey"/> with its own reading,
/// canonical form and verification, found through one table here: RSA, EC, and the <c>AKP</c>
/// type of ML-DSA (RFC 9964). A new key type is a new class and a new row; nothing else branches
/// on the key type.
/// </para>
/// </remarks>
public sealed class AccountKey
{
    /// <summary>The reader of each key type this ACME Server accepts, by its <c>kty</c>, compared exactly.</summary>
    private static readonly Dictionary<string, Func<JsonElement, AccountKeyUse, AccountKeyParseResult>> s_readersByKeyType =
        new(StringComparer.Ordinal)
        {
            ["RSA"] = RsaJwkPublicKey.Read,
            ["EC"] = (jwk, _) => EcJwkPublicKey.Read(jwk),
            ["AKP"] = (jwk, _) => AkpJwkPublicKey.Read(jwk),
        };

    private readonly JwkPublicKey _key;

    internal AccountKey(JwkPublicKey key)
    {
        _key = key;
        Thumbprint = ThumbprintOf(key.CanonicalJwk);
    }

    /// <summary>The one JWS algorithm this key may be used with. An ES256 key signs ES256, never ES384.</summary>
    public JwsAlgorithm Algorithm => _key.Algorithm;

    /// <summary>The JWK with only its required members, in lexicographic order, with no whitespace.</summary>
    public string CanonicalJwk => _key.CanonicalJwk;

    /// <summary>The base64url SHA-256 of <see cref="CanonicalJwk"/> (RFC 7638).</summary>
    public string Thumbprint { get; }

    /// <summary>
    /// Reads the JWK a client sent, canonicalising it so that the thumbprint does not depend on how
    /// the client chose to encode the key.
    /// </summary>
    /// <returns>The key, or a failure worded for the client's <c>badPublicKey</c> problem document.</returns>
    /// <remarks>
    /// A JWK that carries a private member its key type defines (RFC 7518 §6.2.2, §6.3.2) is
    /// refused, though the public key in it is sound: RFC 7515 §4.1.3 makes <c>jwk</c> the public
    /// key, and a client that sent the private half has disclosed it, so it must not become, or
    /// stand for, an Account key.
    /// </remarks>
    public static AccountKeyParseResult Parse(JsonElement jwk)
    {
        AccountKeyParseResult parsed = Parse(jwk, AccountKeyUse.Account);

        if (parsed.IsValid && PrivateMemberOf(jwk, parsed.Key._key) is string member)
        {
            return AccountKeyParseResult.DisclosingPrivateKey(
                $"The JWK carries the private key member '{member}'; send the public key alone, and generate a new key, since this one has been disclosed.");
        }

        return parsed;
    }

    /// <summary>
    /// Reads the JWK of a revocation signed with the certificate's own key (RFC 8555 §7.6), which
    /// is not an Account key: it registers nothing, and whoever holds it can only revoke, the safe
    /// direction. So the floor for an RSA key is only what RS256 can sign with at all, and a
    /// certificate from a template that allows a smaller key can still be revoked with it.
    /// </summary>
    /// <returns>The key, or a failure worded for the client's <c>badPublicKey</c> problem document.</returns>
    public static AccountKeyParseResult ParseCertificateKey(JsonElement jwk) => Parse(jwk, AccountKeyUse.Certificate);

    private static AccountKeyParseResult Parse(JsonElement jwk, AccountKeyUse use)
    {
        if (jwk.ValueKind is not JsonValueKind.Object)
        {
            return AccountKeyParseResult.Invalid("The JWK is not a JSON object.");
        }

        if (!TryGetString(jwk, "kty", out string keyType))
        {
            return AccountKeyParseResult.Invalid("The JWK has no 'kty' member.");
        }

        return s_readersByKeyType.TryGetValue(keyType, out Func<JsonElement, AccountKeyUse, AccountKeyParseResult>? read)
            ? read(jwk, use)
            : AccountKeyParseResult.Invalid($"Key type '{keyType}' is not supported; use an RSA, EC or AKP (ML-DSA) key.");
    }

    /// <summary>Reads a key back from the form <see cref="CanonicalJwk"/> produced, which always parses. It was checked when it became an Account key, so it is not checked again on every request.</summary>
    public static AccountKey FromCanonicalJwk(string canonicalJwk)
    {
        using var document = JsonDocument.Parse(canonicalJwk);

        return Parse(document.RootElement, AccountKeyUse.Stored).Key!;
    }

    /// <summary>
    /// Verifies a JWS signature over its signing input, in the format RFC 7518 prescribes for the
    /// algorithm: PKCS#1 v1.5 for RSA, the fixed-length <c>R || S</c> concatenation for ECDSA, and
    /// the FIPS 204 encoding for ML-DSA.
    /// </summary>
    public bool Verify(ReadOnlySpan<byte> signingInput, ReadOnlySpan<byte> signature) => _key.Verify(signingInput, signature);

    /// <summary>
    /// Whether this is the key in a certificate, compared as a key rather than as an encoding (see
    /// <see cref="PublicKeyValue"/>): a certificate may write the same key in more than one way.
    /// </summary>
    public bool IsKeyOf(PublicKey publicKey) =>
        PublicKeyValue.AreSame(ExportSubjectPublicKeyInfo(), publicKey.ExportSubjectPublicKeyInfo());

    /// <summary>The key as a DER SubjectPublicKeyInfo: what a CSR's key is compared with, so that none is ever issued for the Account key.</summary>
    public byte[] ExportSubjectPublicKeyInfo() => _key.ExportSubjectPublicKeyInfo();

    /// <summary>The first private member of the key type a JWK carries with a value, or null. A member set to null discloses nothing.</summary>
    private static string? PrivateMemberOf(JsonElement jwk, JwkPublicKey key) =>
        key.PrivateMembers
            .FirstOrDefault(name => jwk.TryGetProperty(name, out JsonElement member) && member.ValueKind is not JsonValueKind.Null);

    private static string ThumbprintOf(string canonicalJwk) =>
        Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(canonicalJwk)));

    /// <summary>A JWK member as a string, for every key type's reader.</summary>
    internal static bool TryGetString(JsonElement jwk, string name, out string value)
    {
        // A member that is not a readable string is refused like a missing one (see JsonString).
        if (jwk.TryGetProperty(name, out JsonElement member) && JsonString.TryRead(member, out string? read))
        {
            value = read;

            return true;
        }

        // Stryker disable once String: a caller reads the value only when the method returns true
        value = string.Empty;

        return false;
    }

    /// <summary>A JWK member as the octets of a non-empty, strictly encoded base64url string, for every key type's reader.</summary>
    internal static bool TryGetBase64Url(JsonElement jwk, string name, out byte[] value)
    {
        if (TryGetString(jwk, name, out string encoded) && encoded.Length > 0 && StrictBase64Url.TryDecode(encoded, out byte[]? decoded))
        {
            value = decoded;

            return true;
        }

        value = [];

        return false;
    }

    /// <summary>
    /// Removes leading zero octets a client added beyond the value itself. A value that is all
    /// zeros keeps one octet, since an empty integer is not a number.
    /// </summary>
    internal static byte[] StripLeadingZeros(byte[] value)
    {
        int firstNonZero = 0;

        while (firstNonZero < value.Length - 1 && value[firstNonZero] is 0)
        {
            firstNonZero++;
        }

        return value[firstNonZero..];
    }
}
