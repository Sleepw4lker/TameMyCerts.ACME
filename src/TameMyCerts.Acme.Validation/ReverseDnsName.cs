using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// The reverse-mapping name of an IP address: <c>10.2.0.192.in-addr.arpa</c> (RFC 1034 §5.2.1)
/// or the nibble form under <c>ip6.arpa</c> (RFC 3596 §2.5).
/// </summary>
/// <remarks>
/// RFC 6066 forbids an address literal in the server name indication, so RFC 8738 §6 has a
/// <c>tls-alpn-01</c> attempt for an IP Identifier send this name instead.
/// </remarks>
public static class ReverseDnsName
{
    /// <summary>The reverse-mapping name of the address.</summary>
    public static string For(IPAddress address)
    {
        byte[] bytes = address.GetAddressBytes();
        Array.Reverse(bytes);

        if (address.AddressFamily is AddressFamily.InterNetwork)
        {
            return string.Join('.', bytes) + ".in-addr.arpa";
        }

        StringBuilder name = new();

        foreach (byte octet in bytes)
        {
            name.Append((octet & 0x0F).ToString("x", CultureInfo.InvariantCulture)).Append('.');
            // Stryker disable once Bitwise: a byte widens to a non-negative int, so an unsigned shift gives the same high nibble
            name.Append((octet >> 4).ToString("x", CultureInfo.InvariantCulture)).Append('.');
        }

        return name.Append("ip6.arpa").ToString();
    }
}
