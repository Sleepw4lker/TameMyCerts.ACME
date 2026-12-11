using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Ports;

namespace TameMyCerts.Acme.CertificationAuthority;

/// <summary>
/// What this host's CNG can verify: RSA and ECDSA everywhere, ML-DSA only where the platform says
/// it has post-quantum support (Windows Server 2025 at current patch level).
/// </summary>
[ExcludeFromCodeCoverage(Justification = "Adapter: answers from the platform and holds no logic of its own (ADR 0010).")]
public sealed class PlatformKeyAlgorithmSupport : IKeyAlgorithmSupport
{
    /// <inheritdoc/>
    public bool CanVerify(KeyAlgorithm algorithm) => !KeyAlgorithms.IsMlDsa(algorithm) || MLDsa.IsSupported;
}
