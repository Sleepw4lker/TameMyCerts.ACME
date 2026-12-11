using System.Net;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// Stands in for name resolution: a test says what a name resolves to, and reads back which names
/// were asked about. Nothing leaves the process.
/// </summary>
internal sealed class StubAddressResolver : IAddressResolver
{
    /// <summary>A documentation address (RFC 5737), which the address policy permits.</summary>
    internal static readonly IPAddress Documentation = IPAddress.Parse("192.0.2.10");

    /// <summary>What a given name resolves to, where a test says so.</summary>
    public Dictionary<string, IReadOnlyList<IPAddress>> Addresses { get; } = [];

    /// <summary>What every other name resolves to.</summary>
    public IReadOnlyList<IPAddress> Default { get; init; } = [Documentation];

    /// <summary>Thrown instead of answering, for the name that does not resolve.</summary>
    public Exception? Failure { get; init; }

    /// <summary>The names resolution was asked for, in order.</summary>
    public List<string> Resolved { get; } = [];

    public Task<IReadOnlyList<IPAddress>> AddressesOfAsync(string host, CancellationToken cancellationToken)
    {
        Resolved.Add(host);

        if (Failure is not null)
        {
            return Task.FromException<IReadOnlyList<IPAddress>>(Failure);
        }

        return Task.FromResult(
            Addresses.TryGetValue(host, out IReadOnlyList<IPAddress>? addresses) ? addresses : Default);
    }
}
