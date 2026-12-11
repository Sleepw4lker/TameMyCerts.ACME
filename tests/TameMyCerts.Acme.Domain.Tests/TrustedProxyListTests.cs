using System.Net;

namespace TameMyCerts.Acme.Domain.Tests;

/// <summary>
/// The Trusted Proxies are read like every other range list, take a single address as itself,
/// and never cover more than one network: every address on the list may say which client it
/// forwards for, so a list that covers everyone would let anyone choose the Client Address.
/// </summary>
public sealed class TrustedProxyListTests
{
    private const string Setting = "Acme:TrustedProxies";

    [Theory]
    [InlineData("192.0.2.10", "192.0.2.10/32")]
    [InlineData("2001:db8::10", "2001:db8::10/128")]
    [InlineData("192.0.2.0/24", "192.0.2.0/24")]
    [InlineData("192.0.2.8/29", "192.0.2.8/29")]
    [InlineData("2001:db8:1:2::/64", "2001:db8:1:2::/64")]
    [InlineData("2001:db8:1:2::/96", "2001:db8:1:2::/96")]
    public void An_address_is_a_proxy_of_its_own_and_a_range_up_to_one_network_is_taken_as_written(string entry, string network)
    {
        Assert.True(TrustedProxyList.TryParse([entry], out IReadOnlyList<IPNetwork> proxies, out string? failure));

        Assert.Null(failure);
        Assert.Equal([IPNetwork.Parse(network)], proxies);
    }

    [Fact]
    public void An_empty_list_trusts_no_proxy()
    {
        Assert.True(TrustedProxyList.TryParse([], out IReadOnlyList<IPNetwork> proxies, out string? failure));

        Assert.Null(failure);
        Assert.Empty(proxies);
    }

    [Theory]
    [InlineData("0.0.0.0/0")]
    [InlineData("::/0")]
    public void A_catch_all_is_refused(string entry)
    {
        Assert.False(TrustedProxyList.TryParse(["192.0.2.10", entry], out IReadOnlyList<IPNetwork> proxies, out string? failure));

        Assert.Empty(proxies);
        Assert.Equal(
            $"'{entry}' covers every address, so any sender could say which client it forwards for; list the addresses of the reverse proxies.",
            failure);
    }

    [Theory]
    [InlineData("192.0.2.0/23", "/24")]
    [InlineData("10.0.0.0/8", "/24")]
    [InlineData("2001:db8::/63", "/64")]
    [InlineData("2001:db8::/32", "/64")]
    public void A_range_wider_than_one_network_is_refused(string entry, string widest)
    {
        Assert.False(TrustedProxyList.TryParse([entry], out _, out string? failure));

        Assert.Equal(
            $"'{entry}' is wider than a {widest}, and every address in it may say which client it forwards for; list the addresses of the reverse proxies, or a range of at most a {widest}.",
            failure);
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("127.0.0.0/24")]
    [InlineData("127.255.255.0/24")]
    [InlineData("::1")]
    [InlineData("::/64")]
    public void A_loopback_entry_is_refused_because_a_proxy_on_the_ACME_Host_is_unsupported(string entry)
    {
        Assert.False(TrustedProxyList.TryParse([entry], out _, out string? failure));

        Assert.Equal(
            $"'{entry}' covers a loopback address, and a proxy on the ACME Host itself is not supported: it would make every "
                + "remote caller a caller on this host. Run the proxy on a host of its own (User Guide, Preparing the "
                + "environment, Behind a reverse proxy).",
            failure);
    }

    [Theory]
    [InlineData("126.255.255.0/24")]
    [InlineData("128.0.0.0/24")]
    [InlineData("::2")]
    [InlineData("0:0:0:1::/64")]
    public void An_entry_beside_loopback_is_taken(string entry)
    {
        Assert.True(TrustedProxyList.TryParse([entry], out _, out string? failure), failure);
    }

    [Theory]
    [InlineData("::ffff:0:0/96")]
    [InlineData("::ffff:192.0.2.0/120")]
    [InlineData("::ffff:192.0.2.10")]
    public void An_IPv4_mapped_entry_is_judged_as_the_IPv4_it_wraps_and_refused_in_that_form(string entry)
    {
        // A /96 of the mapped form is every IPv4 address, which a width bound on IPv6 prefixes
        // alone would let through; the shared reader refuses the form whatever its width.
        Assert.False(TrustedProxyList.TryParse([entry], out _, out string? failure));

        Assert.Contains("written in its IPv4-mapped IPv6 form", failure, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("proxy.contoso.com", "'proxy.contoso.com' is not a CIDR range, such as '10.0.0.0/8' or 'fc00::/7'.")]
    [InlineData("10.1/24", "'10.1/24' is not a CIDR range; write the network address in full, as '10.1.0.0/24'.")]
    [InlineData("", "'' is not a CIDR range, such as '10.0.0.0/8' or 'fc00::/7'.")]
    public void An_entry_that_is_neither_an_address_nor_a_range_is_refused_as_every_range_list_refuses_it(string entry, string expected)
    {
        Assert.False(TrustedProxyList.TryParse([entry], out _, out string? failure));

        Assert.Equal(expected, failure);
    }

    [Fact]
    public void A_null_entry_is_refused_as_the_empty_entry_it_is()
    {
        Assert.False(TrustedProxyList.TryParse([null!], out _, out string? failure));

        Assert.Equal("'' is not a CIDR range, such as '10.0.0.0/8' or 'fc00::/7'.", failure);
    }

    [Fact]
    public void Parse_reads_the_list_the_validator_passed()
    {
        Assert.Equal(
            [IPNetwork.Parse("192.0.2.10/32"), IPNetwork.Parse("2001:db8:1:2::/64")],
            TrustedProxyList.Parse(["192.0.2.10", "2001:db8:1:2::/64"], Setting));
    }

    [Fact]
    public void Parse_throws_rather_than_trusts_a_list_the_validator_would_have_refused()
    {
        InvalidOperationException failure = Assert.Throws<InvalidOperationException>(() => TrustedProxyList.Parse(["10.0.0.0/8"], Setting));

        Assert.StartsWith("Acme:TrustedProxies: '10.0.0.0/8' is wider than a /24", failure.Message, StringComparison.Ordinal);
    }
}
