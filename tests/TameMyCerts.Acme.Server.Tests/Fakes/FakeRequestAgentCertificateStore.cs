using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Ports;

namespace TameMyCerts.Acme.Server.Tests.Fakes;

/// <summary>
/// The host's certificate store, as a test stocks it. Nothing here signs anything for real: the
/// wrapping is the platform's and the adapter's, and what a test cares about is which certificate
/// was asked to sign and what was handed to it.
/// </summary>
public sealed class FakeRequestAgentCertificateStore : IRequestAgentCertificateStore
{
    /// <summary>What the store holds.</summary>
    public List<RequestAgentCertificate> Candidates { get; } = [];

    /// <summary>Every request this store was asked to sign, in order.</summary>
    public List<SignedRequest> SignedRequests { get; } = [];

    /// <summary>What reading the store throws, or null when it works.</summary>
    public Exception? ReadFailure { get; set; }

    /// <summary>What signing throws, or null when it works.</summary>
    public Exception? SignFailure { get; set; }

    /// <summary>What signing returns: a stand-in for the PKCS#7 the adapter would produce.</summary>
    public byte[] Signature { get; set; } = [0x30, 0x06, 0x53, 0x49, 0x47, 0x4E, 0x45, 0x44];

    /// <inheritdoc/>
    public IReadOnlyList<RequestAgentCertificate> ReadCandidates() =>
        ReadFailure is not null ? throw ReadFailure : [.. Candidates];

    /// <inheritdoc/>
    public byte[] SignRequest(string thumbprint, byte[] certificateSigningRequestDer)
    {
        SignedRequests.Add(new SignedRequest(thumbprint, certificateSigningRequestDer));

        return SignFailure is not null ? throw SignFailure : Signature;
    }

    /// <summary>
    /// Puts a usable Request Agent Certificate in the store: valid for a year either side of the
    /// clock the harness runs on, carrying the Certificate Request Agent policy, the given issuance
    /// policies (none by default) and a readable key.
    /// </summary>
    public RequestAgentCertificate Add(
        string thumbprint,
        DateTime now,
        IReadOnlyList<string>? applicationPolicies = null,
        bool privateKeyAccessible = true,
        IReadOnlyList<string>? issuancePolicies = null)
    {
        HashSet<string> policies = new(
            applicationPolicies ?? [RequestAgentCertificateSelection.CertificateRequestAgentPolicy],
            StringComparer.Ordinal);

        RequestAgentCertificate candidate = new(
            thumbprint,
            now.AddDays(-1),
            now.AddYears(1),
            policies,
            new HashSet<string>(issuancePolicies ?? [], StringComparer.Ordinal),
            PermitsDigitalSignature: true,
            privateKeyAccessible);

        Candidates.Add(candidate);

        return candidate;
    }

    /// <summary>One request the store was asked to sign.</summary>
    public sealed record SignedRequest(string Thumbprint, byte[] CertificateSigningRequestDer);
}
