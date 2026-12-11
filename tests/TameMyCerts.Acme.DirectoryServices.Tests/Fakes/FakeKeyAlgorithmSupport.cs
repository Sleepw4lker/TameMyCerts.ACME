using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Ports;

namespace TameMyCerts.Acme.DirectoryServices.Tests.Fakes;

/// <summary>What the host can verify, as a test says it: everything, unless an algorithm is listed as beyond it.</summary>
internal sealed class FakeKeyAlgorithmSupport : IKeyAlgorithmSupport
{
    public HashSet<KeyAlgorithm> Unverifiable { get; } = [];

    public bool CanVerify(KeyAlgorithm algorithm) => !Unverifiable.Contains(algorithm);
}
