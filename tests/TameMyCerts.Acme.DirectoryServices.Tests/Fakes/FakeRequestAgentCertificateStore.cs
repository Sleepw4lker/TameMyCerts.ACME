using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Ports;

namespace TameMyCerts.Acme.DirectoryServices.Tests.Fakes;

/// <summary>
/// The host's certificate store as discovery sees it: a list of candidates, and a way to make
/// reading it fail.
/// </summary>
/// <remarks>
/// Discovery never signs anything, so signing here says so rather than returning a plausible
/// nothing.
/// </remarks>
public sealed class FakeRequestAgentCertificateStore : IRequestAgentCertificateStore
{
    /// <summary>What the store holds.</summary>
    public List<RequestAgentCertificate> Candidates { get; } = [];

    /// <summary>What reading the store throws, or null when it works.</summary>
    public Exception? ReadFailure { get; set; }

    /// <inheritdoc/>
    public IReadOnlyList<RequestAgentCertificate> ReadCandidates() =>
        ReadFailure is not null ? throw ReadFailure : [.. Candidates];

    /// <inheritdoc/>
    public byte[] SignRequest(string thumbprint, byte[] certificateSigningRequestDer) =>
        throw new NotSupportedException("Discovery resolves which certificate signs; it never signs.");

    /// <summary>
    /// Puts a usable Request Agent Certificate in the store: valid around the given moment,
    /// carrying the Certificate Request Agent policy, the given issuance policies (none by
    /// default) and a readable private key.
    /// </summary>
    public void Add(
        string thumbprint,
        DateTime now,
        IReadOnlyList<string>? applicationPolicies = null,
        bool privateKeyAccessible = true,
        IReadOnlyList<string>? issuancePolicies = null) =>
        Candidates.Add(new RequestAgentCertificate(
            thumbprint,
            now.AddDays(-1),
            now.AddYears(1),
            new HashSet<string>(
                applicationPolicies ?? [RequestAgentCertificateSelection.CertificateRequestAgentPolicy],
                StringComparer.Ordinal),
            new HashSet<string>(issuancePolicies ?? [], StringComparer.Ordinal),
            PermitsDigitalSignature: true,
            privateKeyAccessible));
}
