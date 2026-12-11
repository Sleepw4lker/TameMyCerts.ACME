using System.Buffers.Text;
using System.Numerics;
using System.Security.Cryptography;
using System.Text.Json;

namespace TameMyCerts.Acme.Domain.Accounts;

/// <summary>An RSA JWK (RFC 7518 §6.3), which signs RS256 only.</summary>
internal sealed class RsaJwkPublicKey : JwkPublicKey
{
    /// <summary>RFC 8555 sets no floor, but a key this weak would be a mistake to accept.</summary>
    private const int MinimumRsaModulusBits = 2048;

    /// <summary>The floor for a key that signs a revocation, above the 62 octets a SHA-256 DigestInfo and PKCS#1 v1.5 padding take in an RS256 signature.</summary>
    private const int MinimumSigningRsaModulusBits = 512;

    /// <summary>The largest RSA modulus either path accepts: 8192 bits. A larger one makes the platform throw when the key is used, which would reach the client as a 500.</summary>
    private const int MaximumRsaModulusBytes = 1024;

    /// <summary>The smallest public exponent an Account key may have, the floor RSA key validation and the reference implementation use.</summary>
    private static readonly BigInteger s_minimumAccountRsaExponent = 65537;

    /// <summary>The private members of an RSA JWK (RFC 7518 §6.3.2).</summary>
    private static readonly string[] s_rsaPrivateMembers = ["d", "p", "q", "dp", "dq", "qi", "oth"];

    private readonly RSAParameters _rsa;

    private RsaJwkPublicKey(RSAParameters rsa, string canonicalJwk)
    {
        _rsa = rsa;
        CanonicalJwk = canonicalJwk;
    }

    /// <inheritdoc/>
    public override JwsAlgorithm Algorithm => JwsAlgorithm.RS256;

    /// <inheritdoc/>
    public override string CanonicalJwk { get; }

    /// <inheritdoc/>
    public override IReadOnlyList<string> PrivateMembers => s_rsaPrivateMembers;

    /// <summary>Reads an RSA JWK, held to the floors of what it is read for.</summary>
    /// <returns>The key, or a failure worded for the client's <c>badPublicKey</c> problem document.</returns>
    public static AccountKeyParseResult Read(JsonElement jwk, AccountKeyUse use)
    {
        (int minimumModulusBits, BigInteger minimumExponent, bool refuseWeakModulus) = use switch
        {
            AccountKeyUse.Account => (MinimumRsaModulusBits, s_minimumAccountRsaExponent, true),
            AccountKeyUse.Certificate => (MinimumSigningRsaModulusBits, RsaPublicKeyRule.MinimumCertificateExponent, false),
            _ => (MinimumRsaModulusBits, s_minimumAccountRsaExponent, false),
        };

        if (!AccountKey.TryGetBase64Url(jwk, "n", out byte[] modulus) || !AccountKey.TryGetBase64Url(jwk, "e", out byte[] exponent))
        {
            return AccountKeyParseResult.Invalid("An RSA JWK needs base64url 'n' and 'e' members.");
        }

        modulus = AccountKey.StripLeadingZeros(modulus);
        exponent = AccountKey.StripLeadingZeros(exponent);

        BigInteger n = new(modulus, isUnsigned: true, isBigEndian: true);

        // In bits, not octets: a 2041- to 2047-bit modulus takes as many octets as a 2048-bit one.
        if (n.GetBitLength() < minimumModulusBits)
        {
            return AccountKeyParseResult.Invalid($"RSA keys must be at least {minimumModulusBits} bits.");
        }

        if (modulus.Length > MaximumRsaModulusBytes)
        {
            return AccountKeyParseResult.Invalid($"RSA keys must be at most {MaximumRsaModulusBytes * 8} bits.");
        }

        if (RsaPublicKeyRule.Fault(n, new BigInteger(exponent, isUnsigned: true, isBigEndian: true), minimumExponent) is string fault)
        {
            return AccountKeyParseResult.Invalid(fault);
        }

        // Only a key that becomes an Account is held to this: the key that signs a revocation can
        // only revoke, and its holder must be able to do so most when the key is weak.
        if (refuseWeakModulus && RsaModulusWeakness.Find(n) is { } weakness)
        {
            return AccountKeyParseResult.Invalid($"The Account key's modulus {weakness}; generate a new key.");
        }

        string canonical =
            $$"""{"e":"{{Base64Url.EncodeToString(exponent)}}","kty":"RSA","n":"{{Base64Url.EncodeToString(modulus)}}"}""";

        return AccountKeyParseResult.Valid(new AccountKey(new RsaJwkPublicKey(
            new RSAParameters { Modulus = modulus, Exponent = exponent },
            canonical)));
    }

    /// <summary>Verifies an RS256 signature: RSASSA-PKCS1-v1_5 with SHA-256.</summary>
    public override bool Verify(ReadOnlySpan<byte> signingInput, ReadOnlySpan<byte> signature)
    {
        using var key = RSA.Create(_rsa);

        return key.VerifyData(signingInput, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    }

    /// <inheritdoc/>
    public override byte[] ExportSubjectPublicKeyInfo()
    {
        using var key = RSA.Create(_rsa);

        return key.ExportSubjectPublicKeyInfo();
    }
}
