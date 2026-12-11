using System.Net;

namespace TameMyCerts.Acme.Domain;

/// <summary>
/// An address in the one form the ACME Server records, counts and compares it in. On a dual-stack
/// host an IPv4 client arrives as an IPv4-mapped IPv6 address (<c>::ffff:192.0.2.10</c>); it is the
/// IPv4 address it wraps (<c>192.0.2.10</c>), which is also how IIS logs and Windows show it. The
/// rate limiter keys on that form, and the <c>SourceAddress</c> of Audit Events and Admin Events and
/// the <c>TmcAcmeClientIp</c> request attribute record it, so one client is one address everywhere.
/// </summary>
/// <remarks>
/// The unwrap and the mask apply to any address, a Validation Target's included.
/// </remarks>
public static class ClientAddress
{
    /// <summary>The address, an IPv4-mapped IPv6 one as the IPv4 address it wraps; any other as it is.</summary>
    /// <param name="address">The address.</param>
    public static IPAddress Canonical(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);

        return address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
    }

    /// <summary>The canonical address as text, or empty when there is none.</summary>
    /// <param name="address">The address, or none.</param>
    public static string Text(IPAddress? address) => address is null ? string.Empty : Canonical(address).ToString();

    /// <summary>
    /// The network the canonical address is in: an IPv4 address cut to its first
    /// <paramref name="ipv4PrefixLength"/> bits, an IPv6 address to its first
    /// <paramref name="ipv6PrefixLength"/>, the rest zero. An IPv6 zone is dropped.
    /// </summary>
    /// <param name="address">The address.</param>
    /// <param name="ipv4PrefixLength">The prefix length of an IPv4 network, 0 to 32.</param>
    /// <param name="ipv6PrefixLength">The prefix length of an IPv6 network, 0 to 128.</param>
    public static IPAddress Network(IPAddress address, int ipv4PrefixLength, int ipv6PrefixLength)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(ipv4PrefixLength);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(ipv4PrefixLength, 32);
        ArgumentOutOfRangeException.ThrowIfNegative(ipv6PrefixLength);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(ipv6PrefixLength, 128);

        byte[] bytes = Canonical(address).GetAddressBytes();
        int prefixLength = bytes.Length == 4 ? ipv4PrefixLength : ipv6PrefixLength;

        for (int index = 0; index < bytes.Length; index++)
        {
            int keptBits = Math.Clamp(prefixLength - (index * 8), 0, 8);
            bytes[index] &= (byte)(0xFF << (8 - keptBits));
        }

        return new IPAddress(bytes);
    }
}
