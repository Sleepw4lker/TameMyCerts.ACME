using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json;

namespace TameMyCerts.Acme.Domain.Accounts;

/// <summary>An EC JWK (RFC 7518 §6.2) on P-256, P-384 or P-521, each of which signs one algorithm only.</summary>
internal sealed class EcJwkPublicKey : JwkPublicKey
{
    /// <summary>The private member of an EC JWK (RFC 7518 §6.2.2).</summary>
    private static readonly string[] s_ecPrivateMembers = ["d"];

    private readonly ECParameters _ec;
    private readonly HashAlgorithmName _hash;

    private EcJwkPublicKey(ECParameters ec, JwsAlgorithm algorithm, HashAlgorithmName hash, string canonicalJwk)
    {
        _ec = ec;
        _hash = hash;
        Algorithm = algorithm;
        CanonicalJwk = canonicalJwk;
    }

    /// <inheritdoc/>
    public override JwsAlgorithm Algorithm { get; }

    /// <inheritdoc/>
    public override string CanonicalJwk { get; }

    /// <inheritdoc/>
    public override IReadOnlyList<string> PrivateMembers => s_ecPrivateMembers;

    /// <summary>Reads an EC JWK. What it is read for sets no floor: a curve is accepted or it is not.</summary>
    /// <returns>The key, or a failure worded for the client's <c>badPublicKey</c> problem document.</returns>
    public static AccountKeyParseResult Read(JsonElement jwk)
    {
        if (!AccountKey.TryGetString(jwk, "crv", out string curveName))
        {
            return AccountKeyParseResult.Invalid("An EC JWK needs a 'crv' member.");
        }

        (ECCurve curve, int coordinateLength, JwsAlgorithm algorithm, HashAlgorithmName hash) = curveName switch
        {
            "P-256" => (ECCurve.NamedCurves.nistP256, 32, JwsAlgorithm.ES256, HashAlgorithmName.SHA256),
            "P-384" => (ECCurve.NamedCurves.nistP384, 48, JwsAlgorithm.ES384, HashAlgorithmName.SHA384),
            "P-521" => (ECCurve.NamedCurves.nistP521, 66, JwsAlgorithm.ES512, HashAlgorithmName.SHA512),
            _ => (default, 0, default, default),
        };

        if (coordinateLength is 0)
        {
            return AccountKeyParseResult.Invalid($"Curve '{curveName}' is not supported; use P-256, P-384 or P-521.");
        }

        if (!AccountKey.TryGetBase64Url(jwk, "x", out byte[] x) || !AccountKey.TryGetBase64Url(jwk, "y", out byte[] y))
        {
            return AccountKeyParseResult.Invalid("An EC JWK needs base64url 'x' and 'y' members.");
        }

        x = AccountKey.StripLeadingZeros(x);
        y = AccountKey.StripLeadingZeros(y);

        if (x.Length > coordinateLength || y.Length > coordinateLength)
        {
            return AccountKeyParseResult.Invalid($"A coordinate is longer than curve '{curveName}' allows.");
        }

        // Fixed-length coordinates keep their leading zeros: this is the padding that makes the
        // thumbprint of a key whose coordinate happens to start with a zero byte come out right.
        x = LeftPad(x, coordinateLength);
        y = LeftPad(y, coordinateLength);

        ECParameters parameters = new() { Curve = curve, Q = new ECPoint { X = x, Y = y } };

        // Windows CNG reports a point that is not on the curve as an unsupported curve, wrapping
        // the cryptographic error, so both are the same answer here.
        try
        {
            using var _ = ECDsa.Create(parameters);
        }
        catch (Exception exception) when (exception is CryptographicException or PlatformNotSupportedException)
        {
            return AccountKeyParseResult.Invalid($"The point is not on curve '{curveName}'.");
        }

        string canonical =
            $$"""{"crv":"{{curveName}}","kty":"EC","x":"{{Base64Url.EncodeToString(x)}}","y":"{{Base64Url.EncodeToString(y)}}"}""";

        return AccountKeyParseResult.Valid(new AccountKey(new EcJwkPublicKey(parameters, algorithm, hash, canonical)));
    }

    /// <summary>Verifies an ECDSA signature in the fixed-length <c>R || S</c> concatenation RFC 7518 §3.4 prescribes.</summary>
    public override bool Verify(ReadOnlySpan<byte> signingInput, ReadOnlySpan<byte> signature)
    {
        using var ecdsa = ECDsa.Create(_ec);

        return ecdsa.VerifyData(signingInput, signature, _hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }

    /// <inheritdoc/>
    public override byte[] ExportSubjectPublicKeyInfo()
    {
        using var ecdsa = ECDsa.Create(_ec);

        return ecdsa.ExportSubjectPublicKeyInfo();
    }

    private static byte[] LeftPad(byte[] value, int length)
    {
        byte[] padded = new byte[length];
        value.CopyTo(padded, length - value.Length);

        return padded;
    }
}
