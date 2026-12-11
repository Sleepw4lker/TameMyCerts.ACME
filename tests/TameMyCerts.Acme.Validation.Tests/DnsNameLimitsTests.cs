using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// The names a Validation Target's answer may hand on to a DNS lookup: RFC 1035's lengths for every
/// lookup, and a host name's characters for a query, so that what the libraries below would refuse
/// with an exception of their own is refused first as the Validation Target's fault.
/// </summary>
public sealed class DnsNameLimitsTests
{
    private static readonly string s_label63 = new('a', 63);

    [Theory]
    [InlineData("www.example.test")]
    [InlineData("www.example.test.")]
    [InlineData("_acme-challenge.Example-1.test")]
    public void Lets_a_name_within_the_limits_through(string name)
    {
        string? fault = DnsNameLimits.LengthFaultOf(name);

        Assert.Null(fault);
        DnsNameLimits.ThrowIfNotQueryable(name);
    }

    [Fact]
    public void Lets_a_name_of_exactly_255_octets_through_with_or_without_its_trailing_dot()
    {
        // Four length octets, 63 + 63 + 63 + 61 octets of labels and the root: 255.
        string name = $"{s_label63}.{s_label63}.{s_label63}.{new string('a', 61)}";

        Assert.Null(DnsNameLimits.LengthFaultOf(name));
        Assert.Null(DnsNameLimits.LengthFaultOf(name + "."));
        DnsNameLimits.ThrowIfNotQueryable(name);
    }

    [Theory]
    [InlineData("")]
    [InlineData(".")]
    [InlineData("a..example.test")]
    [InlineData(".example.test")]
    [InlineData("example.test..")]
    public void Refuses_a_name_with_an_empty_label(string name)
    {
        Assert.Equal("a label is empty or longer than 63 octets", DnsNameLimits.LengthFaultOf(name));
    }

    [Fact]
    public void Counts_a_label_in_octets_not_in_characters()
    {
        // Thirty-two characters of two octets each in UTF-8.
        string name = new string('ä', 32) + ".example.test";

        Assert.Equal("a label is empty or longer than 63 octets", DnsNameLimits.LengthFaultOf(name));
        Assert.Null(DnsNameLimits.LengthFaultOf(new string('ä', 31) + ".example.test"));
    }

    [Fact]
    public void Refuses_a_label_of_64_octets()
    {
        Assert.Equal("a label is empty or longer than 63 octets", DnsNameLimits.LengthFaultOf(s_label63 + "a.example.test"));
    }

    [Fact]
    public void Refuses_a_name_of_256_octets()
    {
        string name = $"{s_label63}.{s_label63}.{s_label63}.{new string('a', 62)}";

        Assert.Equal("it is longer than 255 octets", DnsNameLimits.LengthFaultOf(name));
    }

    [Fact]
    public void Says_why_a_query_cannot_ask_for_a_name_that_is_too_long()
    {
        string name = s_label63 + "a.example.test";

        DnsQueryException exception = Assert.Throws<DnsQueryException>(() => DnsNameLimits.ThrowIfNotQueryable(name));

        Assert.Equal($"{name} is not a name a DNS query can ask for: a label is empty or longer than 63 octets.", exception.Message);
    }

    [Fact]
    public void Says_that_a_name_is_too_long_before_what_its_characters_are()
    {
        string name = "*" + s_label63 + ".example.test";

        DnsQueryException exception = Assert.Throws<DnsQueryException>(() => DnsNameLimits.ThrowIfNotQueryable(name));

        Assert.Equal($"{name} is not a name a DNS query can ask for: a label is empty or longer than 63 octets.", exception.Message);
    }

    [Theory]
    [InlineData(@"\255\255.example.test")]
    [InlineData(@"a\.b.example.test")]
    [InlineData("a b.example.test")]
    [InlineData("*.example.test")]
    [InlineData("bücher.example.test")]
    [InlineData("a\u0001b.example.test")]
    public void Refuses_to_query_a_name_with_a_character_a_host_name_does_not_have(string name)
    {
        // DnsClient.NET writes the octets of such a name in an answer as escapes, and neither path
        // that asks reads them back; asking would ask for another name, or throw.
        DnsQueryException exception = Assert.Throws<DnsQueryException>(() => DnsNameLimits.ThrowIfNotQueryable(name));

        Assert.Equal(
            $"{name} is not a name a DNS query can ask for: a label holds a character other than a letter, a digit, a hyphen or an underscore.",
            exception.Message);
    }
}
