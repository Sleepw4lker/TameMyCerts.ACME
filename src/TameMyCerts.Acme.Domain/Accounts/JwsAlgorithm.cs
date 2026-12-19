namespace TameMyCerts.Acme.Domain.Accounts;

/// <summary>
/// The JWS signature algorithms the ACME Server accepts. Anything else is rejected with
/// <c>badSignatureAlgorithm</c>, which simple-acme uses as a signal to fall back to one of these.
/// </summary>
/// <remarks>
/// Each member's <c>alg</c> header value is written in <see cref="JwsAlgorithms"/>, and the key
/// type that signs with it is one <see cref="AccountKey"/> reads. EdDSA is not here because no
/// target client uses it, and adding it would mean supporting a key type none of them can produce.
/// An algorithm is added by a release, never by a setting (ADR 0113).
/// </remarks>
public enum JwsAlgorithm
{
    /// <summary>RSASSA-PKCS1-v1_5 with SHA-256, for an RSA key of at least 2048 bits.</summary>
    RS256,

    /// <summary>ECDSA on curve P-256 with SHA-256.</summary>
    ES256,

    /// <summary>ECDSA on curve P-384 with SHA-384.</summary>
    ES384,

    /// <summary>ECDSA on curve P-521 with SHA-512.</summary>
    ES512,

    /// <summary>Pure ML-DSA with the 44 parameter set (FIPS 204) and an empty context, for an <c>AKP</c> key (RFC 9964).</summary>
    MlDsa44,

    /// <summary>Pure ML-DSA with the 65 parameter set (FIPS 204) and an empty context, for an <c>AKP</c> key (RFC 9964).</summary>
    MlDsa65,

    /// <summary>Pure ML-DSA with the 87 parameter set (FIPS 204) and an empty context, for an <c>AKP</c> key (RFC 9964).</summary>
    MlDsa87,
}
