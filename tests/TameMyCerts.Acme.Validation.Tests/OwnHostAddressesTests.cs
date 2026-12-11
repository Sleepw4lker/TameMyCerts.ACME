using System.Net;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>Which addresses count as the ACME Server's own host, for Readiness and Validation alike.</summary>
public sealed class OwnHostAddressesTests
{
    private static OwnHostAddresses Host() =>
        new(new StubHostAddressSource("192.0.2.10", "2001:db8::10", "fe80::1234%6"));

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("::1")]
    [InlineData("::ffff:127.0.0.1")]
    [InlineData("192.0.2.10")]
    [InlineData("::ffff:192.0.2.10")]
    [InlineData("2001:db8::10")]
    [InlineData("fe80::1234")]
    [InlineData("fe80::1234%6")]
    [InlineData("fe80::1234%9")]
    public void Includes_loopback_and_every_address_an_interface_carries(string address)
    {
        Assert.True(Host().Includes(IPAddress.Parse(address)));
    }

    [Theory]
    [InlineData("192.0.2.11")]
    [InlineData("2001:db8::11")]
    [InlineData("fe80::5678%6")]
    [InlineData("::ffff:192.0.2.11")]
    public void Does_not_include_the_address_of_a_neighbour(string address)
    {
        Assert.False(Host().Includes(IPAddress.Parse(address)));
    }

    [Fact]
    public void Refuses_to_judge_no_address()
    {
        Assert.Equal("address", Assert.Throws<ArgumentNullException>(() => Host().Includes(null!)).ParamName);
    }

    [Fact]
    public void Follows_the_interfaces_as_they_change()
    {
        var addresses = new MutableSource();
        OwnHostAddresses host = new(addresses);

        Assert.False(host.Includes(IPAddress.Parse("192.0.2.20")));

        addresses.Own = [IPAddress.Parse("192.0.2.20")];

        Assert.True(host.Includes(IPAddress.Parse("192.0.2.20")));
    }

    private sealed class MutableSource : Ports.IHostAddressSource
    {
        public IReadOnlyCollection<IPAddress> Own { get; set; } = [];

        public IReadOnlyCollection<IPAddress> Current() => Own;
    }
}
