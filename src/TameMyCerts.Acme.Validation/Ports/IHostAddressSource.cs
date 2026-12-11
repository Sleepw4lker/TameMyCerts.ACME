using System.Net;

namespace TameMyCerts.Acme.Validation.Ports;

/// <summary>
/// The port onto the network interfaces of the machine the ACME Server runs on: every address
/// they carry at this moment, IPv4 and IPv6, link-local ones included.
/// </summary>
/// <remarks>
/// What the addresses mean is <see cref="OwnHostAddresses"/>'s business, decided above this port;
/// the adapter only reads them, and keeps the reading fresh as the operating system reports
/// changes (a DHCP lease, a new adapter).
/// </remarks>
public interface IHostAddressSource
{
    /// <summary>The unicast addresses of the host's interfaces, as they stand now.</summary>
    IReadOnlyCollection<IPAddress> Current();
}
