namespace TameMyCerts.Acme.Domain.Tests;

/// <summary>
/// An address is read only as it is written: the shorthand, octal and hexadecimal forms the
/// platform would quietly turn into another address are not written in full.
/// </summary>
public sealed class NetworkRangeListTests
{
    [Theory]
    [InlineData("192.0.2.10", true)]
    [InlineData("0.0.0.0", true)]
    [InlineData("10.1", false)]
    [InlineData("010.0.0.1", false)]
    [InlineData("0x7f.1", false)]
    [InlineData("167772161", false)]
    [InlineData("2001:db8::1", true)]
    [InlineData("2001:DB8::1", true)]
    [InlineData("::ffff:192.0.2.10", true)]
    [InlineData("not an address", true)]
    public void An_IPv4_address_is_written_in_full_only_as_the_platform_writes_it_back(string address, bool inFull)
    {
        Assert.Equal(inFull, NetworkRangeList.IsWrittenInFull(address));
    }
}
