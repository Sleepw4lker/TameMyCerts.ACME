using System.Net;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Server.Tests.Fakes;

/// <summary>Stands in for the host's network interfaces, so that no test depends on the machine it runs on.</summary>
public sealed class FakeHostAddressSource : IHostAddressSource
{
    /// <summary>The addresses the interfaces carry; none unless a test says so.</summary>
    public List<IPAddress> Addresses { get; } = [];

    /// <summary>What reading the interfaces throws, as the platform does when it cannot enumerate them; null, the default, for a read that works.</summary>
    public Exception? Failure { get; set; }

    public IReadOnlyCollection<IPAddress> Current() => Failure is null ? [.. Addresses] : throw Failure;
}
