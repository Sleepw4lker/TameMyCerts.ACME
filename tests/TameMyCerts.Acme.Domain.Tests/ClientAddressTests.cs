using System.Net;

namespace TameMyCerts.Acme.Domain.Tests;

/// <summary>
/// One address, one form: an IPv4 client that arrives through a dual-stack socket is its IPv4
/// address, wherever the ACME Server records, counts or compares it.
/// </summary>
public sealed class ClientAddressTests
{
    [Theory]
    [InlineData("::ffff:192.0.2.10", "192.0.2.10")]
    [InlineData("192.0.2.10", "192.0.2.10")]
    [InlineData("2001:db8::10", "2001:db8::10")]
    [InlineData("::192.0.2.10", "::192.0.2.10")]
    [InlineData("fe80::1%6", "fe80::1%6")]
    public void An_IPv4_mapped_address_is_the_IPv4_address_it_wraps_and_any_other_is_kept(string address, string canonical)
    {
        Assert.Equal(canonical, ClientAddress.Canonical(IPAddress.Parse(address)).ToString());
        Assert.Equal(canonical, ClientAddress.Text(IPAddress.Parse(address)));
    }

    [Fact]
    public void No_address_is_empty_text()
    {
        Assert.Equal(string.Empty, ClientAddress.Text(null));
    }

    [Fact]
    public void Canonical_refuses_no_address()
    {
        Assert.Throws<ArgumentNullException>(() => ClientAddress.Canonical(null!));
    }

    [Theory]
    [InlineData("192.0.2.77", 24, 48, "192.0.2.0")]
    [InlineData("::ffff:192.0.2.77", 24, 48, "192.0.2.0")]
    [InlineData("192.0.2.77", 32, 64, "192.0.2.77")]
    [InlineData("192.0.2.77", 0, 64, "0.0.0.0")]
    [InlineData("198.51.100.255", 20, 64, "198.51.96.0")]
    [InlineData("2001:db8:1:2:3:4:5:6", 24, 48, "2001:db8:1::")]
    [InlineData("2001:db8:1:2:aaaa:bbbb:cccc:dddd", 32, 64, "2001:db8:1:2::")]
    [InlineData("2001:db8:1:ffff:aaaa:bbbb:cccc:dddd", 32, 61, "2001:db8:1:fff8::")]
    [InlineData("2001:db8:1:2:3:4:5:6", 32, 128, "2001:db8:1:2:3:4:5:6")]
    [InlineData("2001:db8:1:2:3:4:5:6", 32, 0, "::")]
    [InlineData("fe80::1%6", 32, 128, "fe80::1")]
    public void A_network_keeps_the_prefix_of_the_canonical_address_and_zeroes_the_rest(string address, int ipv4PrefixLength, int ipv6PrefixLength, string network)
    {
        Assert.Equal(network, ClientAddress.Network(IPAddress.Parse(address), ipv4PrefixLength, ipv6PrefixLength).ToString());
    }

    [Theory]
    [InlineData(-1, 64)]
    [InlineData(33, 64)]
    [InlineData(32, -1)]
    [InlineData(32, 129)]
    public void A_prefix_length_outside_the_address_is_refused(int ipv4PrefixLength, int ipv6PrefixLength)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => ClientAddress.Network(IPAddress.Loopback, ipv4PrefixLength, ipv6PrefixLength));
    }

    [Fact]
    public void A_network_refuses_no_address()
    {
        Assert.Throws<ArgumentNullException>(() => ClientAddress.Network(null!, 32, 64));
    }
}
