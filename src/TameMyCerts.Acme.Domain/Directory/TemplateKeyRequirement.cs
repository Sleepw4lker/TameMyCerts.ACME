using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Domain.Directory;

/// <summary>
/// What a Certificate Template says about the key it issues for: the algorithm it states, and for
/// RSA the smallest modulus it accepts. What a CSR's <see cref="KeyShape"/> is matched against.
/// </summary>
/// <remarks>
/// The Certification Authority enforces the minimum key size itself and the algorithm not at all
/// ([MS-WCCE] 3.2.2.6.2.1.4.5.2 has the size rule; no rule reads the algorithm), so this match is
/// the only place in the chain where a template's algorithm means anything. It is derived from the
/// template and never from a setting of this ACME Server's own (ADR 0041).
/// </remarks>
/// <param name="StatedAlgorithm">
/// The value of the template's <c>msPKI-Asymmetric-Algorithm</c> property as the directory holds
/// it, and empty when the template states none.
/// </param>
/// <param name="Algorithm">
/// What the stated algorithm means, or null when the template states none or states one no CSR
/// can carry.
/// </param>
/// <param name="MinimumRsaKeySize">
/// The <c>msPKI-Minimal-Key-Size</c> attribute, which only an RSA template is judged by: for ECDSA
/// and ML-DSA the curve or parameter set fixes the size.
/// </param>
/// <param name="VerifiableOnThisHost">
/// Whether this host can verify a signature made with the algorithm, which it cannot for ML-DSA
/// without post-quantum support in CNG.
/// </param>
public sealed record TemplateKeyRequirement(
    string StatedAlgorithm,
    KeyAlgorithm? Algorithm,
    int MinimumRsaKeySize,
    bool VerifiableOnThisHost)
{
    /// <summary>Whether the template accepts a key of this shape: the same algorithm, curve or parameter set exactly (ADR 0060), and for RSA at least the minimum size.</summary>
    public bool Accepts(KeyShape key) =>
        Algorithm is KeyAlgorithm algorithm
        && key.Algorithm == algorithm
        && (algorithm is not KeyAlgorithm.Rsa || key.RsaKeySize >= MinimumRsaKeySize);

    /// <summary>The keys the template accepts, as a person reads it.</summary>
    public string Describe() => Algorithm switch
    {
        KeyAlgorithm.Rsa => $"RSA of at least {MinimumRsaKeySize} bits",
        KeyAlgorithm algorithm => KeyAlgorithms.Describe(algorithm),
        null => StatedAlgorithm.Length is 0 ? "no stated algorithm" : StatedAlgorithm,
    };
}
