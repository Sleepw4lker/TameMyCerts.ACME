using System.Net;
using System.Net.Sockets;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Server.Tests.Fakes;

/// <summary>
/// Stands in for name resolution, so that no test reaches the network to find out where a server
/// owner's host is. Every name resolves to a documentation address (RFC 5737) unless a test says
/// otherwise, which is an address the Validation target policy permits.
/// </summary>
public sealed class FakeAddressResolver : IAddressResolver
{
    private readonly List<string> _resolved = [];

    /// <summary>The address every name resolves to unless <see cref="Addresses"/> says otherwise.</summary>
    public static readonly IPAddress Documentation = IPAddress.Parse("192.0.2.10");

    /// <summary>What a given name resolves to, where a test says so. An empty list is a name with no address.</summary>
    public IDictionary<string, IReadOnlyList<IPAddress>> Addresses { get; } =
        new Dictionary<string, IReadOnlyList<IPAddress>>(StringComparer.OrdinalIgnoreCase);

    /// <summary>Names that do not resolve at all.</summary>
    public ISet<string> Unresolvable { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

    /// <summary>The names resolution was asked for, in order.</summary>
    public IReadOnlyList<string> Resolved
    {
        get
        {
            lock (_resolved)
            {
                return [.. _resolved];
            }
        }
    }

    public Task<IReadOnlyList<IPAddress>> AddressesOfAsync(string host, CancellationToken cancellationToken)
    {
        lock (_resolved)
        {
            _resolved.Add(host);
        }

        if (Unresolvable.Contains(host))
        {
            return Task.FromException<IReadOnlyList<IPAddress>>(
                new SocketException((int)SocketError.HostNotFound));
        }

        return Task.FromResult(
            Addresses.TryGetValue(host, out IReadOnlyList<IPAddress>? addresses) ? addresses : [Documentation]);
    }
}
