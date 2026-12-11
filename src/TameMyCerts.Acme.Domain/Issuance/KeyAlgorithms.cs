namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>
/// The two spellings of a <see cref="KeyAlgorithm"/> this ACME Server meets: the name a
/// Certificate Template states, and the words a person reads.
/// </summary>
/// <remarks>
/// The template names are the values of the <c>msPKI-Asymmetric-Algorithm</c> property: the
/// CNG algorithm identifiers for RSA and the ECDSA curves ([MS-WCCE] 3.1.2.4.2.2.2.5), and the
/// <c>ML-DSA:44</c> form the AD CS console and <c>certreq</c> use for the post-quantum sets, which
/// is what the sibling TameMyCerts policy module matches against live templates. The ECDH curve
/// names map to the same shapes as the ECDSA ones: the AD CS console writes <c>ECDH_P256</c> for a
/// template whose purpose is signature and encryption, the key is the same P-256 point either
/// way, and the Certification Authority issues for a P-256 key whichever name the template states.
/// The keyAgreement bit such a template adds to the certificate does not keep it from serving TLS:
/// an <c>id-ecPublicKey</c> key is restricted only by its key usage (RFC 5480 2.1, 3), keyAgreement
/// is consistent with server authentication (RFC 5280 4.2.1.12), and TLS signs with the key, so it
/// needs digitalSignature rather than keyAgreement now that static ECDH key exchange is gone
/// (RFC 8422).
/// </remarks>
public static class KeyAlgorithms
{
    private static readonly Dictionary<string, KeyAlgorithm> s_byTemplateName =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ["RSA"] = KeyAlgorithm.Rsa,
            ["ECDSA_P256"] = KeyAlgorithm.EcdsaP256,
            ["ECDSA_P384"] = KeyAlgorithm.EcdsaP384,
            ["ECDSA_P521"] = KeyAlgorithm.EcdsaP521,
            ["ECDH_P256"] = KeyAlgorithm.EcdsaP256,
            ["ECDH_P384"] = KeyAlgorithm.EcdsaP384,
            ["ECDH_P521"] = KeyAlgorithm.EcdsaP521,
            ["ML-DSA:44"] = KeyAlgorithm.MlDsa44,
            ["ML-DSA:65"] = KeyAlgorithm.MlDsa65,
            ["ML-DSA:87"] = KeyAlgorithm.MlDsa87,
        };

    /// <summary>
    /// The algorithm a Certificate Template's <c>msPKI-Asymmetric-Algorithm</c> property names, or
    /// null when it names one this ACME Server cannot match a CSR against.
    /// </summary>
    public static KeyAlgorithm? FromTemplateName(string name) =>
        s_byTemplateName.TryGetValue(name, out KeyAlgorithm algorithm) ? algorithm : null;

    /// <summary>The algorithm as a person reads it, with the curve or parameter set.</summary>
    public static string Describe(KeyAlgorithm algorithm) => algorithm switch
    {
        KeyAlgorithm.Rsa => "RSA",
        KeyAlgorithm.EcdsaP256 => "ECDSA P-256",
        KeyAlgorithm.EcdsaP384 => "ECDSA P-384",
        KeyAlgorithm.EcdsaP521 => "ECDSA P-521",
        KeyAlgorithm.MlDsa44 => "ML-DSA-44",
        KeyAlgorithm.MlDsa65 => "ML-DSA-65",
        KeyAlgorithm.MlDsa87 => "ML-DSA-87",
        _ => throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "Unknown key algorithm."),
    };

    /// <summary>Whether the algorithm is one of the ML-DSA parameter sets, which only a host with post-quantum CNG can verify.</summary>
    public static bool IsMlDsa(KeyAlgorithm algorithm) =>
        algorithm is KeyAlgorithm.MlDsa44 or KeyAlgorithm.MlDsa65 or KeyAlgorithm.MlDsa87;
}
