using System.Net;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>Stands in for the host's network interfaces, carrying whichever addresses a test gives it.</summary>
internal sealed class StubHostAddressSource(params string[] addresses) : IHostAddressSource
{
    public IReadOnlyCollection<IPAddress> Current() => [.. addresses.Select(IPAddress.Parse)];
}
