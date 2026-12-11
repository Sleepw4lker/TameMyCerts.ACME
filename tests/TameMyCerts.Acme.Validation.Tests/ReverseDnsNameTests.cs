using System.Net;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// The reverse-mapping name RFC 8738 §6 has a tls-alpn-01 attempt send as server name indication
/// for an IP Identifier, in place of the address literal RFC 6066 forbids.
/// </summary>
public sealed class ReverseDnsNameTests
{
    [Theory]
    [InlineData("192.0.2.10", "10.2.0.192.in-addr.arpa")]
    [InlineData("10.0.0.1", "1.0.0.10.in-addr.arpa")]
    public void Reverses_an_IPv4_address_under_in_addr_arpa(string address, string expected)
    {
        Assert.Equal(expected, ReverseDnsName.For(IPAddress.Parse(address)));
    }

    [Theory]
    [InlineData("2001:db8::1", "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa")]
    [InlineData("fe80::abcd", "d.c.b.a.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa")]
    public void Reverses_an_IPv6_address_nibble_by_nibble_under_ip6_arpa(string address, string expected)
    {
        // The first is the worked example in RFC 8738 §6.
        Assert.Equal(expected, ReverseDnsName.For(IPAddress.Parse(address)));
    }
}
