using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Domain.Ports;

/// <summary>
/// What this host's cryptography can do: whether a signature made with a given algorithm can be
/// verified here at all.
/// </summary>
/// <remarks>
/// RSA and ECDSA are verifiable on every host the ACME Server runs on. ML-DSA is verifiable only
/// where CNG has post-quantum support, which Windows Server 2025 at current patch level has and
/// earlier versions do not. A CSR's signature is its proof of possession, so a key this host cannot
/// verify a signature for is a key the ACME Server cannot accept a request for, and a Certificate
/// Template issuing for it is not Servable on this host.
/// </remarks>
public interface IKeyAlgorithmSupport
{
    /// <summary>Whether this host can verify a signature made with the given algorithm.</summary>
    bool CanVerify(KeyAlgorithm algorithm);
}
