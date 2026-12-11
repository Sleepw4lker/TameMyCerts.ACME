using TameMyCerts.Acme.Domain.Orders;

namespace TameMyCerts.Acme.Domain.Tests.Orders;

/// <summary>
/// What is accepted as an Identifier and in what spelling, and what is refused with which reason.
/// </summary>
public sealed class IdentifierTests
{
    [Theory]
    [InlineData("dns", "WWW.Example.TEST", IdentifierType.Dns, "www.example.test")]
    [InlineData("dns", "host", IdentifierType.Dns, "host")]
    [InlineData("dns", "host1", IdentifierType.Dns, "host1")]
    [InlineData("dns", "1.2.3.4.example.com", IdentifierType.Dns, "1.2.3.4.example.com")]
    [InlineData("dns", "1234.example.test", IdentifierType.Dns, "1234.example.test")]
    [InlineData("dns", "99999999999", IdentifierType.Dns, "99999999999")]
    [InlineData("dns", "xn--bcher-kva.example", IdentifierType.Dns, "xn--bcher-kva.example")]
    [InlineData("dns", "*.xn--bcher-kva.example", IdentifierType.Dns, "*.xn--bcher-kva.example")]
    [InlineData("dns", "XN--BCHER-KVA.example", IdentifierType.Dns, "xn--bcher-kva.example")]
    [InlineData("dns", "*.example.test", IdentifierType.Dns, "*.example.test")]
    [InlineData("dns", "*.10-0-0-1.example.test", IdentifierType.Dns, "*.10-0-0-1.example.test")]
    [InlineData("ip", "192.0.2.10", IdentifierType.Ip, "192.0.2.10")]
    [InlineData("ip", "2001:DB8:0:0::1", IdentifierType.Ip, "2001:db8::1")]
    [InlineData("dns", "10.in-addr.arpa", IdentifierType.Dns, "10.in-addr.arpa")]
    [InlineData("dns", "1.2.0.192.in-addr.arpa", IdentifierType.Dns, "1.2.0.192.in-addr.arpa")]
    [InlineData("dns", "*.2.0.192.in-addr.arpa", IdentifierType.Dns, "*.2.0.192.in-addr.arpa")]
    [InlineData("dns", "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.B.D.0.1.0.0.2.IP6.ARPA", IdentifierType.Dns, "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa")]
    public void Accepts_a_name_in_its_canonical_spelling(string type, string value, IdentifierType expectedType, string expectedValue)
    {
        IdentifierParseResult result = Identifier.Parse(type, value);

        Assert.True(result.IsValid);
        Assert.Equal(new Identifier(expectedType, expectedValue), result.Identifier);
        Assert.Equal(type, result.Identifier.TypeName);
    }

    [Theory]
    [InlineData(null, "www.example.test", "urn:ietf:params:acme:error:unsupportedIdentifier", "Identifier type '' is not supported; use 'dns' or 'ip'.")]
    [InlineData("DNS", "www.example.test", "urn:ietf:params:acme:error:unsupportedIdentifier", "Identifier type 'DNS' is not supported; use 'dns' or 'ip'.")]
    [InlineData("dns", null, "urn:ietf:params:acme:error:malformed", "An identifier needs a non-empty value.")]
    [InlineData("dns", "", "urn:ietf:params:acme:error:malformed", "An identifier needs a non-empty value.")]
    [InlineData("ip", "", "urn:ietf:params:acme:error:malformed", "An identifier needs a non-empty value.")]
    [InlineData("dns", " ", "urn:ietf:params:acme:error:rejectedIdentifier", "DNS name ' ' contains a character other than letters, digits, hyphens and dots.")]
    [InlineData("ip", " ", "urn:ietf:params:acme:error:rejectedIdentifier", "' ' is not an IP address.")]
    [InlineData("dns", "www..example.test", "urn:ietf:params:acme:error:rejectedIdentifier", "DNS name 'www..example.test' has a label that is empty or longer than 63 characters.")]
    [InlineData("dns", "www.example.test.", "urn:ietf:params:acme:error:rejectedIdentifier", "DNS name 'www.example.test.' has a label that is empty or longer than 63 characters.")]
    [InlineData("dns", "*.", "urn:ietf:params:acme:error:rejectedIdentifier", "DNS name '*.' has a label that is empty or longer than 63 characters.")]
    [InlineData("dns", "-www.example.test", "urn:ietf:params:acme:error:rejectedIdentifier", "DNS name '-www.example.test' has a label that starts or ends with a hyphen.")]
    [InlineData("dns", "www-.example.test", "urn:ietf:params:acme:error:rejectedIdentifier", "DNS name 'www-.example.test' has a label that starts or ends with a hyphen.")]
    [InlineData("dns", "www.*.example.test", "urn:ietf:params:acme:error:rejectedIdentifier", "DNS name 'www.*.example.test' contains a character other than letters, digits, hyphens and dots.")]
    [InlineData("dns", "bücher.example", "urn:ietf:params:acme:error:rejectedIdentifier", "DNS name 'bücher.example' contains a character that is not ASCII; send internationalized names as A-labels (xn--...).")]
    [InlineData("dns", "\u212Aelvin.example", "urn:ietf:params:acme:error:rejectedIdentifier", "DNS name '\u212Aelvin.example' contains a character that is not ASCII; send internationalized names as A-labels (xn--...).")]
    [InlineData("dns", "Www.Exa mple.TEST", "urn:ietf:params:acme:error:rejectedIdentifier", "DNS name 'Www.Exa mple.TEST' contains a character other than letters, digits, hyphens and dots.")]
    [InlineData("dns", "xn--a.example", "urn:ietf:params:acme:error:rejectedIdentifier", "DNS name 'xn--a.example' has a label that begins with 'xn--' but is not valid Punycode (RFC 3492); send the A-label your IDN conversion produces.")]
    [InlineData("dns", "www.xn--abc.example", "urn:ietf:params:acme:error:rejectedIdentifier", "DNS name 'www.xn--abc.example' has a label that begins with 'xn--' but is not valid Punycode (RFC 3492); send the A-label your IDN conversion produces.")]
    [InlineData("dns", "*.xn--bcher-kva-xn--x.example", "urn:ietf:params:acme:error:rejectedIdentifier", "DNS name '*.xn--bcher-kva-xn--x.example' has a label that begins with 'xn--' but is not valid Punycode (RFC 3492); send the A-label your IDN conversion produces.")]
    [InlineData("dns", "XN--99999999.example", "urn:ietf:params:acme:error:rejectedIdentifier", "DNS name 'XN--99999999.example' has a label that begins with 'xn--' but is not valid Punycode (RFC 3492); send the A-label your IDN conversion produces.")]
    [InlineData("dns", "192.0.2.10", "urn:ietf:params:acme:error:rejectedIdentifier", "'192.0.2.10' is an IP address; send it with type 'ip'.")]
    [InlineData("dns", "::1", "urn:ietf:params:acme:error:rejectedIdentifier", "'::1' is an IP address; send it with type 'ip'.")]
    [InlineData("dns", "1234", "urn:ietf:params:acme:error:rejectedIdentifier", "'1234' reads as the IPv4 address 0.0.4.210 everywhere it is looked up, so it cannot be validated as a DNS name; to order an address, send it with type 'ip' in dotted-decimal form.")]
    [InlineData("dns", "167837953", "urn:ietf:params:acme:error:rejectedIdentifier", "'167837953' reads as the IPv4 address 10.1.1.1 everywhere it is looked up, so it cannot be validated as a DNS name; to order an address, send it with type 'ip' in dotted-decimal form.")]
    [InlineData("dns", "0X0a010101", "urn:ietf:params:acme:error:rejectedIdentifier", "'0X0a010101' reads as the IPv4 address 10.1.1.1 everywhere it is looked up, so it cannot be validated as a DNS name; to order an address, send it with type 'ip' in dotted-decimal form.")]
    [InlineData("dns", "10.1", "urn:ietf:params:acme:error:rejectedIdentifier", "'10.1' reads as the IPv4 address 10.0.0.1 everywhere it is looked up, so it cannot be validated as a DNS name; to order an address, send it with type 'ip' in dotted-decimal form.")]
    [InlineData("dns", "10.0.0", "urn:ietf:params:acme:error:rejectedIdentifier", "'10.0.0' reads as the IPv4 address 10.0.0.0 everywhere it is looked up, so it cannot be validated as a DNS name; to order an address, send it with type 'ip' in dotted-decimal form.")]
    [InlineData("dns", "010.0.0.1", "urn:ietf:params:acme:error:rejectedIdentifier", "'010.0.0.1' reads as the IPv4 address 8.0.0.1 everywhere it is looked up, so it cannot be validated as a DNS name; to order an address, send it with type 'ip' in dotted-decimal form.")]
    [InlineData("ip", "192.0.2", "urn:ietf:params:acme:error:rejectedIdentifier", "'192.0.2' is not an IPv4 address in dotted-decimal form.")]
    [InlineData("ip", "fe80::1%3", "urn:ietf:params:acme:error:rejectedIdentifier", "'fe80::1%3' is not an IP address.")]
    [InlineData("ip", "www.example.test", "urn:ietf:params:acme:error:rejectedIdentifier", "'www.example.test' is not an IP address.")]
    [InlineData("dns", "_acme-challenge.example.test", "urn:ietf:params:acme:error:rejectedIdentifier", "DNS name '_acme-challenge.example.test' contains a character other than letters, digits, hyphens and dots.")]
    [InlineData("dns", "www_1.example.test", "urn:ietf:params:acme:error:rejectedIdentifier", "DNS name 'www_1.example.test' contains a character other than letters, digits, hyphens and dots.")]
    [InlineData("dns", "*.*.example", "urn:ietf:params:acme:error:rejectedIdentifier", "DNS name '*.*.example' contains a character other than letters, digits, hyphens and dots.")]
    [InlineData("dns", "*", "urn:ietf:params:acme:error:rejectedIdentifier", "DNS name '*' contains a character other than letters, digits, hyphens and dots.")]
    [InlineData("ip", "010.0.0.1", "urn:ietf:params:acme:error:rejectedIdentifier", "'010.0.0.1' is not an IPv4 address in dotted-decimal form.")]
    [InlineData("ip", "0x0a.0.0.1", "urn:ietf:params:acme:error:rejectedIdentifier", "'0x0a.0.0.1' is not an IPv4 address in dotted-decimal form.")]
    [InlineData("ip", "167772161", "urn:ietf:params:acme:error:rejectedIdentifier", "'167772161' is not an IPv4 address in dotted-decimal form.")]
    public void Refuses_what_cannot_be_an_Identifier_naming_the_reason(string? type, string? value, string problemType, string failure)
    {
        IdentifierParseResult result = Identifier.Parse(type, value);

        Assert.False(result.IsValid);
        Assert.Equal(problemType, result.ProblemType);
        Assert.Equal(failure, result.Detail);
    }

    [Theory]
    [InlineData("*.10.0.0.1", "'*.10.0.0.1' is a wildcard over the IP address 10.0.0.1; a wildcard needs a DNS name.")]
    [InlineData("*.::1", "'*.::1' is a wildcard over the IP address ::1; a wildcard needs a DNS name.")]
    [InlineData("*.10.1", "'*.10.1' is a wildcard over a name that reads as the IPv4 address 10.0.0.1 everywhere it is looked up; a wildcard needs a DNS name.")]
    [InlineData("*.1234", "'*.1234' is a wildcard over a name that reads as the IPv4 address 0.0.4.210 everywhere it is looked up; a wildcard needs a DNS name.")]
    [InlineData("*.0x0a010101", "'*.0x0a010101' is a wildcard over a name that reads as the IPv4 address 10.1.1.1 everywhere it is looked up; a wildcard needs a DNS name.")]
    public void Refuses_a_wildcard_over_a_name_that_reads_as_an_IP_address(string value, string failure)
    {
        // The wildcard's Authorization names its base name (RFC 8555 §7.1.4), and an address
        // spelled as a dns Identifier is refused everywhere else, so it is refused under a '*.' too.
        IdentifierParseResult result = Identifier.Parse("dns", value);

        Assert.False(result.IsValid);
        Assert.Equal("urn:ietf:params:acme:error:rejectedIdentifier", result.ProblemType);
        Assert.Equal(failure, result.Detail);
    }

    [Theory]
    [InlineData("[2001:db8::1]")]
    [InlineData("[2001:db8::1]:443")]
    [InlineData("[2001:db8::1]:0")]
    public void Refuses_an_IPv6_address_in_brackets_or_with_a_port_rather_than_ordering_the_address_inside(string value)
    {
        // RFC 8738 §3: the value is the address as RFC 5952 writes it. The platform's parser
        // also reads the URL host form, brackets and port, and hands back the address alone;
        // the client asked for something that is not an address, and is told so.
        IdentifierParseResult result = Identifier.Parse("ip", value);

        Assert.False(result.IsValid);
        Assert.Equal("urn:ietf:params:acme:error:rejectedIdentifier", result.ProblemType);
        Assert.Equal($"'{value}' is not an IP address.", result.Detail);
    }

    [Theory]
    [InlineData("::ffff:10.0.0.1", "10.0.0.1")]
    [InlineData("::FFFF:a00:1", "10.0.0.1")]
    [InlineData("::ffff:127.0.0.1", "127.0.0.1")]
    [InlineData("0:0:0:0:0:ffff:c000:20a", "192.0.2.10")]
    public void Refuses_an_IPv4_mapped_address_naming_the_IPv4_form_to_order(string value, string ipv4)
    {
        // No host has ::ffff:0:0/96 on the wire: the certificate would name a 16-byte address no
        // client connecting to the IPv4 host compares with, and the host would have two Identifiers.
        IdentifierParseResult result = Identifier.Parse("ip", value);

        Assert.False(result.IsValid);
        Assert.Equal("urn:ietf:params:acme:error:rejectedIdentifier", result.ProblemType);
        Assert.Equal(
            $"'{value}' is an IPv4 address written as an IPv4-mapped IPv6 address; order it as '{ipv4}'.",
            result.Detail);
    }

    [Theory]
    [InlineData("::fffe:10.0.0.1")]
    [InlineData("::ffff:0:a00:1")]
    [InlineData("2002:a00:1::1")]
    [InlineData("2001:0:4136:e378:8000:63bf:3fff:fdd2")]
    public void Accepts_an_IPv6_address_next_to_the_IPv4_mapped_prefix(string value)
    {
        // Only ::ffff:0:0/96 is refused. 6to4, Teredo and the IPv4-translated prefix are real IPv6
        // addresses, left to the deny lists (#910).
        Assert.True(Identifier.Parse("ip", value).IsValid);
    }

    [Theory]
    [InlineData(IdentifierType.Dns, "*.example.test", "dns:*.example.test")]
    [InlineData(IdentifierType.Dns, "www.example.test", "dns:www.example.test")]
    [InlineData(IdentifierType.Ip, "2001:db8::1", "ip:2001:db8::1")]
    public void An_Identifier_prints_as_its_canonical_text(IdentifierType type, string value, string expected)
    {
        Identifier identifier = new(type, value);

        Assert.Equal(expected, identifier.ToString());
        Assert.Equal(expected, $"{identifier}");
    }

    [Fact]
    public void An_Identifier_set_hashes_the_same_whatever_its_order_case_or_repetition()
    {
        Identifier a = new(IdentifierType.Dns, "a.example.test");
        Identifier b = new(IdentifierType.Dns, "b.example.test");

        string expected = Identifier.SetHash([a, b]);

        Assert.Equal(expected, Identifier.SetHash([b, a]));
        Assert.Equal(expected, Identifier.SetHash([b, a, b, a]));
        Assert.Equal(expected, Identifier.SetHash([new(IdentifierType.Dns, "B.EXAMPLE.TEST"), a]));
    }

    [Fact]
    public void Identifier_sets_that_differ_in_a_name_or_a_type_hash_differently_and_the_hash_is_a_lowercase_SHA_256()
    {
        Identifier name = new(IdentifierType.Dns, "192.0.2.1");
        Identifier address = new(IdentifierType.Ip, "192.0.2.1");
        Identifier other = new(IdentifierType.Dns, "other.example.test");

        string[] hashes = [Identifier.SetHash([name]), Identifier.SetHash([address]), Identifier.SetHash([name, other]), Identifier.SetHash([])];

        Assert.Equal(hashes.Length, hashes.Distinct().Count());
        Assert.All(hashes, hash => Assert.Matches("^[0-9a-f]{64}$", hash));
        Assert.Equal(
            "fcab8c0cc10047b86f163f175f98375ba05682ec26faf35c1da877ba926db6b3",
            Identifier.SetHash([new(IdentifierType.Dns, "example.test")]));
    }

    [Fact]
    public void A_set_of_several_Identifiers_hashes_them_in_ascending_ordinal_order_as_stored_hashes_were_made()
    {
        // The SHA-256 of "dns:a.example.test\ndns:b.example.test". Stored hashes are compared with
        // this one, so the order is part of the key, not a detail.
        string hash = Identifier.SetHash([new(IdentifierType.Dns, "b.example.test"), new(IdentifierType.Dns, "a.example.test")]);

        Assert.Equal("16d4b289bba18fb6ea9e69ec77ad9f453a5b2ae8158af4ddf8ffd223d115bc35", hash);
    }

    [Fact]
    public void Refuses_a_DNS_name_longer_than_253_characters_echoing_only_its_start()
    {
        string label = new('a', 63);
        string name = string.Join('.', label, label, label, label, "x");

        IdentifierParseResult result = Identifier.Parse("dns", name);

        Assert.False(result.IsValid);
        Assert.Equal($"DNS name '{name[..64]}...' is longer than 253 characters.", result.Detail);
    }

    [Fact]
    public void Accepts_a_DNS_name_of_exactly_253_characters()
    {
        string label = new('a', 63);
        string name = string.Join('.', label, label, label, new string('b', 61));

        IdentifierParseResult result = Identifier.Parse("dns", name);

        Assert.Equal(253, name.Length);
        Assert.True(result.IsValid);
        Assert.Equal(name, result.Identifier.Value);
    }

    [Fact]
    public void Refuses_a_label_longer_than_63_characters()
    {
        string name = new string('a', 64) + ".example.test";

        IdentifierParseResult result = Identifier.Parse("dns", name);

        Assert.Equal($"DNS name '{name[..64]}...' has a label that is empty or longer than 63 characters.", result.Detail);
    }

    [Fact]
    public void Echoes_only_the_start_of_a_long_name_in_every_rejection()
    {
        string name = new string('a', 60) + "-." + new string('b', 60) + ".example.test";

        IdentifierParseResult result = Identifier.Parse("dns", name);

        Assert.Equal($"DNS name '{name[..64]}...' has a label that starts or ends with a hyphen.", result.Detail);
    }

    [Fact]
    public void Echoes_only_the_start_of_an_absurd_IP_value()
    {
        string value = new('9', 100);

        IdentifierParseResult result = Identifier.Parse("ip", value);

        Assert.Equal($"'{value[..64]}...' is not an IP address.", result.Detail);
    }

    [Theory]
    [InlineData(IdentifierType.Dns, "*.example.test", true, "example.test")]
    [InlineData(IdentifierType.Dns, "www.example.test", false, "www.example.test")]
    [InlineData(IdentifierType.Ip, "192.0.2.10", false, "192.0.2.10")]
    [InlineData(IdentifierType.Ip, "*.192.0.2.10", false, "*.192.0.2.10")]
    public void A_wildcard_is_a_DNS_name_whose_leftmost_label_is_a_star(IdentifierType type, string value, bool wildcard, string baseName)
    {
        Identifier identifier = new(type, value);

        Assert.Equal(wildcard, identifier.IsWildcard);
        Assert.Equal(new Identifier(type, baseName), identifier.WithoutWildcard);
    }

    [Fact]
    public void Identifiers_are_written_as_one_value_sorted_so_that_the_same_set_always_reads_the_same_way()
    {
        Identifier[] oneOrder = [new(IdentifierType.Dns, "www.example.test"), new(IdentifierType.Ip, "192.0.2.10")];
        Identifier[] another = [new(IdentifierType.Ip, "192.0.2.10"), new(IdentifierType.Dns, "www.example.test")];

        Assert.Equal("dns:www.example.test ip:192.0.2.10", Identifier.Join(oneOrder));
        Assert.Equal(Identifier.Join(oneOrder), Identifier.Join(another));
        Assert.Equal("", Identifier.Join([]));
    }

    [Fact]
    public void Positions_of_a_single_type_Order_collapse_to_one_run()
    {
        (Identifier, string)[] labelled = [.. Enumerable.Range(1, 100).Select(index => (new Identifier(IdentifierType.Dns, $"n{index:D3}.example.test"), "dns-01"))];

        Assert.Equal("dns-01=1-100", Identifier.JoinPositions(labelled));
    }

    [Fact]
    public void Positions_count_from_one_in_the_order_Join_writes_whatever_order_the_names_arrive_in()
    {
        Identifier a = new(IdentifierType.Dns, "a.example.test");
        Identifier b = new(IdentifierType.Dns, "b.example.test");
        Identifier www = new(IdentifierType.Dns, "www.example.test");
        Identifier address = new(IdentifierType.Ip, "192.0.2.1");

        string positions = Identifier.JoinPositions([(address, "http-01"), (www, "http-01"), (b, "dns-01"), (a, "dns-01")]);

        Assert.Equal("dns:a.example.test dns:b.example.test dns:www.example.test ip:192.0.2.1", Identifier.Join([address, www, b, a]));
        Assert.Equal("dns-01=1-2 http-01=3-4", positions);
    }

    [Fact]
    public void A_wildcard_sorts_before_its_names_and_an_address_after_every_DNS_name_as_in_Join()
    {
        // '*' sorts before letters and digits, and 'dns:' before 'ip:': positions follow Join's
        // canonical ordinal order, not the Authorizations' order by type and value.
        Identifier wildcard = new(IdentifierType.Dns, "*.example.test");
        Identifier name = new(IdentifierType.Dns, "example.test");
        Identifier address = new(IdentifierType.Ip, "10.0.0.1");

        Assert.Equal("dns-01=1 http-01=2 tls-alpn-01=3", Identifier.JoinPositions([(address, "tls-alpn-01"), (name, "http-01"), (wildcard, "dns-01")]));
    }

    [Fact]
    public void Positions_that_are_not_consecutive_are_separate_runs_and_groups_sort_by_label()
    {
        (Identifier, string)[] labelled =
        [
            (new Identifier(IdentifierType.Dns, "a.example.test"), "http-01"),
            (new Identifier(IdentifierType.Dns, "b.example.test"), "dns-01"),
            (new Identifier(IdentifierType.Dns, "c.example.test"), "dns-01"),
            (new Identifier(IdentifierType.Dns, "d.example.test"), "http-01"),
            (new Identifier(IdentifierType.Dns, "e.example.test"), "unknown"),
            (new Identifier(IdentifierType.Dns, "f.example.test"), "dns-01"),
            (new Identifier(IdentifierType.Dns, "g.example.test"), "http-01"),
            (new Identifier(IdentifierType.Dns, "h.example.test"), "http-01"),
        ];

        Assert.Equal("dns-01=2-3;6 http-01=1;4;7-8 unknown=5", Identifier.JoinPositions(labelled));
    }

    [Fact]
    public void No_Identifiers_have_no_positions()
    {
        Assert.Equal("", Identifier.JoinPositions([]));
    }

    [Fact]
    public void Positions_of_the_largest_Order_stay_short_whatever_the_names()
    {
        // Every other name proved by another type: the worst case for runs, with a hundred names.
        (Identifier, string)[] labelled = [.. Enumerable.Range(0, Order.MaximumIdentifiers).Select(index =>
            (new Identifier(IdentifierType.Dns, $"n{index:D3}." + new string('x', 240)), index % 2 == 0 ? "dns-persist-01" : "tls-alpn-01"))];

        Assert.InRange(Identifier.JoinPositions(labelled).Length, 1, 500);
    }

    [Theory]
    [InlineData("dns:www.example.test ip:192.0.2.10", "dns", "www.example.test", true)]
    [InlineData("dns:www.example.test ip:192.0.2.10", "ip", "192.0.2.10", true)]
    [InlineData("dns:www.example.test", "dns", "api.example.test", false)]
    [InlineData("dns:192.0.2.10", "ip", "192.0.2.10", false)]
    [InlineData("", "dns", "www.example.test", false)]
    public void Two_sets_of_Identifiers_share_a_name_only_when_the_type_and_the_value_both_match(
        string joined,
        string type,
        string value,
        bool shared)
    {
        // The type is part of the comparison: the DNS name "192.0.2.10" is not the IP Identifier
        // 192.0.2.10, and a certificate for one does not cover the other.
        IdentifierParseResult parsed = Identifier.Parse(type, value);
        Assert.True(parsed.IsValid);

        Assert.Equal(shared, Identifier.ShareAny(joined, [parsed.Identifier!]));
    }
}
