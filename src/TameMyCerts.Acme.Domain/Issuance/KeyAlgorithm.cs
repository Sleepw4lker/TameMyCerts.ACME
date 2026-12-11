namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>
/// The key algorithms a certificate can be requested for: what a CSR's key is, and what a
/// Certificate Template says it issues for.
/// </summary>
/// <remarks>
/// Every value is a signing algorithm, because a PKCS#10 request is self-signed to prove
/// possession of its key and a key that cannot sign cannot arrive in one. That rules out ML-KEM,
/// ECDH and Diffie-Hellman whatever a Certificate Template says, and EdDSA is absent because
/// neither AD CS nor any target client supports it. For ECDSA the curve is part of the algorithm,
/// as it is in a Certificate Template, and for ML-DSA the parameter set.
/// </remarks>
public enum KeyAlgorithm
{
    /// <summary>RSA, of whatever size; a Certificate Template states a minimum.</summary>
    Rsa,

    /// <summary>ECDSA on the P-256 curve.</summary>
    EcdsaP256,

    /// <summary>ECDSA on the P-384 curve.</summary>
    EcdsaP384,

    /// <summary>ECDSA on the P-521 curve.</summary>
    EcdsaP521,

    /// <summary>ML-DSA with the 44 parameter set (FIPS 204).</summary>
    MlDsa44,

    /// <summary>ML-DSA with the 65 parameter set (FIPS 204).</summary>
    MlDsa65,

    /// <summary>ML-DSA with the 87 parameter set (FIPS 204).</summary>
    MlDsa87,
}
