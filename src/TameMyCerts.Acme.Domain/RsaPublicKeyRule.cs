using System.Formats.Asn1;
using System.Numerics;

namespace TameMyCerts.Acme.Domain;

/// <summary>
/// What makes an RSA public key a real key, wherever the ACME Server meets one: an Account key, the
/// certificate key that signs a revocation, and the key of a CSR. One rule, so that no path accepts
/// a key another refuses for being no key at all.
/// </summary>
/// <remarks>
/// <para>
/// The modulus is a positive INTEGER (RFC 8017 A.1.1) and odd, since an RSA modulus is the product
/// of two odd primes. A negative one is read as a different size by different readers, and an even
/// one is factored by halving it.
/// </para>
/// <para>
/// The public exponent is odd and at least 3. With e = 1 a signature is the padded hash itself, so
/// anyone can make one from public data and it proves nothing about the key's holder: for a CSR the
/// proof of possession, for a revocation the right to revoke. An Account key is held to a higher
/// floor on top. The exponent is at most 64 bits because Windows CNG throws for a longer one when
/// it imports the key, which would reach the client as a server error rather than a refusal.
/// </para>
/// </remarks>
internal static class RsaPublicKeyRule
{
    /// <summary>The longest public exponent CNG imports.</summary>
    private const int MaximumExponentBits = 64;

    /// <summary>The smallest public exponent that is a real key, and all a certificate key is held to, since a Certificate Template may have allowed e = 3.</summary>
    public static BigInteger MinimumCertificateExponent { get; } = 3;

    /// <summary>Reads an RFC 8017 A.1.1 RSAPublicKey: SEQUENCE { modulus INTEGER, publicExponent INTEGER }.</summary>
    /// <exception cref="AsnContentException">The bytes are not an RSAPublicKey in DER.</exception>
    public static (BigInteger Modulus, BigInteger Exponent) Read(ReadOnlyMemory<byte> rsaPublicKey)
    {
        AsnReader key = new AsnReader(rsaPublicKey, AsnEncodingRules.DER).ReadSequence();
        BigInteger modulus = key.ReadInteger();

        return (modulus, key.ReadInteger());
    }

    /// <summary>What makes the key no real RSA key, worded for the client, or <see langword="null"/> when it is one.</summary>
    /// <param name="modulus">The modulus as the key states it, signed.</param>
    /// <param name="exponent">The public exponent as the key states it, signed.</param>
    /// <param name="minimumExponent">The floor for the exponent on this path: <see cref="MinimumCertificateExponent"/> or higher.</param>
    public static string? Fault(BigInteger modulus, BigInteger exponent, BigInteger minimumExponent)
    {
        if (modulus.Sign <= 0)
        {
            return "The RSA modulus must be positive.";
        }

        if (modulus.IsEven)
        {
            return "The RSA modulus must be odd.";
        }

        if (exponent.GetBitLength() > MaximumExponentBits)
        {
            return $"The RSA public exponent must be at most {MaximumExponentBits} bits.";
        }

        if (exponent.IsEven)
        {
            return "The RSA public exponent must be odd.";
        }

        if (exponent < minimumExponent)
        {
            return $"The RSA public exponent must be at least {minimumExponent}.";
        }

        return null;
    }
}
