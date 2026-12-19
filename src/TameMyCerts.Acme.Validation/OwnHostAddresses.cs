using System.Net;
using System.Net.Sockets;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// Whether an address is one of the ACME Server's own host. One instance for the process, so that
/// the Readiness Endpoint deciding who is "on this host" and Validation deciding which targets
/// lead back to it can never disagree (ADR 0044, ADR 0070).
/// </summary>
/// <remarks>
/// Addresses are compared as hosts are, not as strings are: an IPv4 address in its IPv4-mapped
/// IPv6 form is the IPv4 address, and an IPv6 address is the same address whichever interface
/// zone (<c>%6</c>) it is written with, because the zone says which link a link-local address
/// was reached on and nothing about which host it belongs to.
/// </remarks>
public sealed class OwnHostAddresses(IHostAddressSource source)
{
    /// <summary>
    /// Whether <paramref name="address"/> is loopback or carried by one of the host's interfaces.
    /// </summary>
    /// <param name="address">An address a connection comes from, or one Validation would connect to.</param>
    public bool Includes(IPAddress address)
    {
        // Stryker disable once Statement: ClientAddress.Canonical, the next call, throws the same ArgumentNullException for a parameter of the same name
        ArgumentNullException.ThrowIfNull(address);

        IPAddress candidate = Normalize(address);

        return IPAddress.IsLoopback(candidate)
            || source.Current().Any(own => Normalize(own).Equals(candidate));
    }

    /// <summary>
    /// One of the host's interface addresses that <paramref name="range"/> covers, or null when it
    /// covers none. Loopback is the caller's to judge.
    /// </summary>
    /// <param name="range">A range of addresses, IPv4 or IPv6.</param>
    public IPAddress? OwnAddressIn(IPNetwork range) =>
        source.Current().Select(Normalize).FirstOrDefault(range.Contains);

    private static IPAddress Normalize(IPAddress address)
    {
        IPAddress canonical = ClientAddress.Canonical(address);

        // An IPv6 address built from its bytes has no zone; IPAddress.Equals would otherwise
        // tell fe80::1%6 from fe80::1.
        // Stryker disable once Conditional: an address without a zone, built again from its bytes, equals it and reads the same
        return canonical.AddressFamily is AddressFamily.InterNetworkV6 && canonical.ScopeId is not 0
            ? new IPAddress(canonical.GetAddressBytes())
            : canonical;
    }
}
