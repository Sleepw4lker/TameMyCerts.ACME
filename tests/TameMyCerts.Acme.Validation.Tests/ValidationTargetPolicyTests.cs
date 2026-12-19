using System.Net;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain.Orders;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// Which addresses the ACME Server will reach out to in order to perform a Challenge: the classes
/// it refuses whatever the configuration says, the private ranges it serves because that is its
/// purpose, the ranges a deployment draws for itself, and how a refusal is worded for a client.
/// </summary>
public sealed class ValidationTargetPolicyTests
{
    [Theory]
    [InlineData("127.0.0.1", "a loopback address")]
    [InlineData("127.1.2.3", "a loopback address")]
    [InlineData("::1", "a loopback address")]
    [InlineData("0.0.0.0", "an unspecified address")]
    [InlineData("::", "an unspecified address")]
    [InlineData("255.255.255.255", "the broadcast address")]
    [InlineData("169.254.0.1", "a link-local address")]
    [InlineData("fe80::1", "a link-local address")]
    [InlineData("224.0.0.1", "a multicast address")]
    [InlineData("239.255.255.250", "a multicast address")]
    [InlineData("ff02::1", "a multicast address")]
    [InlineData("64:ff9b::", "an address that stands in for an IPv4 one")]
    [InlineData("64:ff9b:1::10", "an address that stands in for an IPv4 one")]
    [InlineData("::192.0.2.10", "an address that stands in for an IPv4 one")]
    public void Refuses_an_address_that_could_not_be_a_server_owner_s_host(string address, string reason)
    {
        // The ACME Server's own loopback is where its Readiness Endpoint answers, so a Challenge
        // must not be able to reach it.
        Assert.Equal(reason, ValidationTargets.Policy().Refuses(IPAddress.Parse(address), ValidationTargetKind.Connection));
    }

    [Theory]
    [InlineData(ValidationTargetKind.Connection)]
    [InlineData(ValidationTargetKind.Query)]
    public void Refuses_a_class_it_always_refuses_even_where_a_deployment_permitted_the_range(ValidationTargetKind kind)
    {
        // ADR 0044: the fixed classes are the tier no setting reaches, so a permit list that
        // happens to cover loopback cannot re-admit the Readiness Endpoint.
        ValidationTargetPolicy policy = ValidationTargets.Policy(new ValidationOptions
        {
            PermittedConnectionTargets = ["127.0.0.0/8"],
            PermittedQueryTargets = ["127.0.0.0/8"],
        });

        Assert.Equal("a loopback address", policy.Refuses(IPAddress.Parse("127.0.0.1"), kind));
    }

    [Theory]
    [InlineData(ValidationTargetKind.Connection)]
    [InlineData(ValidationTargetKind.Query)]
    public void Names_the_fixed_class_rather_than_the_deployment_s_range_where_both_refuse_an_address(ValidationTargetKind kind)
    {
        // The fixed class is the tier no setting reaches, so it is the reason given; a deny list
        // that also happens to cover loopback adds nothing to it.
        ValidationTargetPolicy policy = ValidationTargets.Policy(new ValidationOptions
        {
            DeniedConnectionTargets = ["127.0.0.0/8"],
            DeniedQueryTargets = ["127.0.0.0/8"],
        });

        Assert.Equal("a loopback address", policy.Refuses(IPAddress.Parse("127.0.0.1"), kind));
    }

    [Theory]
    [InlineData("10.0.0.1")]
    [InlineData("172.16.0.1")]
    [InlineData("172.31.255.254")]
    [InlineData("192.168.1.1")]
    [InlineData("100.64.0.1")]
    [InlineData("fd00::1")]
    [InlineData("fec0::1")]
    public void Permits_a_private_address_because_that_is_what_this_ACME_Server_is_for(string address)
    {
        // ADR 0044: certifying hosts on a private corporate network is the purpose, not an edge
        // case, and nothing refuses them until a deployment writes a range of its own. An internal
        // AD CS PKI issuing for 10.0.0.0/8 is the ordinary deployment.
        Assert.Null(ValidationTargets.Policy().Refuses(IPAddress.Parse(address), ValidationTargetKind.Connection));
    }

    [Theory]
    [InlineData("192.0.2.10")]
    [InlineData("198.51.100.1")]
    [InlineData("2001:db8::1")]
    [InlineData("93.184.216.34")]
    [InlineData("2606:2800:220:1::1")]
    [InlineData("172.15.0.1")]
    [InlineData("172.32.0.1")]
    [InlineData("100.63.0.1")]
    [InlineData("100.128.0.1")]
    [InlineData("11.0.0.1")]
    [InlineData("169.1.1.1")]
    [InlineData("::1:0:0")]
    public void Permits_an_address_a_host_can_be_reached_at(string address)
    {
        // The documentation ranges are permitted too: nothing answers there, so they are no probe
        // target, and refusing them would refuse the addresses this repository's own tests use.
        Assert.Null(ValidationTargets.Policy().Refuses(IPAddress.Parse(address), ValidationTargetKind.Connection));
    }

    [Theory]
    [InlineData("2002:7f00:1::1", "2002::/16")]
    [InlineData("2002:c000:20a::1", "2002::/16")]
    [InlineData("2001:0:4136:e378:8000:63bf:3fff:fdd2", "2001::/32")]
    [InlineData("2001:0:7f00:1::1", "2001::/32")]
    [InlineData("::ffff:0:7f00:1", "::ffff:0:0:0/96")]
    [InlineData("::ffff:0:c000:20a", "::ffff:0:0:0/96")]
    [InlineData("0.0.0.1", "0.0.0.0/8")]
    [InlineData("0.1.2.3", "0.0.0.0/8")]
    [InlineData("240.0.0.1", "240.0.0.0/4")]
    [InlineData("255.255.255.254", "240.0.0.0/4")]
    public void Leaves_transition_prefixes_and_reserved_IPv4_space_to_the_deployment_s_deny_list(string address, string range)
    {
        // Decided for v1.0.0: 6to4, Teredo, the IPv4-translated prefix, 0.0.0.0/8 beyond 0.0.0.0
        // and 240.0.0.0/4 are not fixed classes. None of them is the ACME Server's own loopback,
        // and whether a network routes them is the deployment's to say (the configuration guide's
        // public-CA list denies every one of them but the IPv4-translated prefix, which is in no
        // IANA special-purpose registry).
        var candidate = IPAddress.Parse(address);
        ValidationTargetPolicy denying = ValidationTargets.Policy(new ValidationOptions
        {
            DeniedConnectionTargets = [range],
            DeniedQueryTargets = [range],
        });

        Assert.Null(ValidationTargets.Policy().Refuses(candidate, ValidationTargetKind.Connection));
        Assert.Null(ValidationTargets.Policy().Refuses(candidate, ValidationTargetKind.Query));
        Assert.Equal("an excluded address", denying.Refuses(candidate, ValidationTargetKind.Connection));
        Assert.Equal("an excluded address", denying.Refuses(candidate, ValidationTargetKind.Query));
    }

    [Fact]
    public void Judges_an_IPv4_address_written_as_an_IPv6_one_as_what_it_is()
    {
        ValidationTargetPolicy policy = ValidationTargets.Policy(new ValidationOptions
        {
            DeniedConnectionTargets = ["198.51.100.0/24"],
        });

        Assert.Equal("a loopback address", policy.Refuses(IPAddress.Parse("::ffff:127.0.0.1"), ValidationTargetKind.Connection));
        Assert.Null(policy.Refuses(IPAddress.Parse("::ffff:192.0.2.10"), ValidationTargetKind.Connection));
        Assert.Equal("an excluded address", policy.Refuses(IPAddress.Parse("::ffff:198.51.100.1"), ValidationTargetKind.Connection));
    }

    [Theory]
    [InlineData("::ffff:169.254.169.254", "a link-local address")]
    [InlineData("::ffff:224.0.0.1", "a multicast address")]
    [InlineData("::ffff:255.255.255.255", "the broadcast address")]
    [InlineData("::ffff:0.0.0.0", "an unspecified address")]
    public void Refuses_an_IPv4_address_of_a_fixed_class_written_as_an_IPv6_one_for_the_class_it_is_in(string address, string expected)
    {
        // The IPv6 checks know none of these IPv4 classes; only reading the address as the IPv4
        // one it is keeps a metadata service at 169.254.169.254 out of reach in this form.
        ValidationTargetPolicy policy = ValidationTargets.Policy();

        Assert.Equal(expected, policy.Refuses(IPAddress.Parse(address), ValidationTargetKind.Connection));
        Assert.Equal(expected, policy.Refuses(IPAddress.Parse(address), ValidationTargetKind.Query));
    }

    [Fact]
    public void Refuses_to_choose_from_no_list_of_addresses()
    {
        Assert.Equal(
            "addresses",
            Assert.Throws<ArgumentNullException>(() => ValidationTargets.Policy().Permitted(null!, ValidationTargetKind.Connection)).ParamName);
    }

    [Fact]
    public void Keeps_the_addresses_a_host_can_be_reached_at_in_the_order_they_were_resolved()
    {
        IReadOnlyList<IPAddress> permitted = ValidationTargets.Policy().Permitted(
            [
                IPAddress.Parse("127.0.0.1"),
                IPAddress.Parse("192.0.2.10"),
                IPAddress.Parse("169.254.1.1"),
                IPAddress.Parse("2001:db8::1"),
            ],
            ValidationTargetKind.Connection);

        Assert.Equal([IPAddress.Parse("192.0.2.10"), IPAddress.Parse("2001:db8::1")], permitted);
    }

    [Theory]
    [InlineData(ValidationTargetKind.Connection)]
    [InlineData(ValidationTargetKind.Query)]
    public void Refuses_an_address_in_a_range_the_deployment_denied(ValidationTargetKind kind)
    {
        ValidationTargetPolicy policy = ValidationTargets.Policy(new ValidationOptions
        {
            DeniedConnectionTargets = ["10.0.1.0/24"],
            DeniedQueryTargets = ["10.0.1.0/24"],
        });

        Assert.Equal("an excluded address", policy.Refuses(IPAddress.Parse("10.0.1.5"), kind));
        Assert.Null(policy.Refuses(IPAddress.Parse("10.0.2.5"), kind));
    }

    [Fact]
    public void Refuses_a_denied_address_however_specific_the_range_that_permitted_it()
    {
        // Precedence is flat: a deployment that wants only part of a range writes that part as the
        // permit list and leaves the deny list empty, rather than carving a hole in a denial.
        ValidationTargetPolicy policy = ValidationTargets.Policy(new ValidationOptions
        {
            DeniedConnectionTargets = ["10.0.0.0/8"],
            PermittedConnectionTargets = ["10.1.0.0/16"],
        });

        Assert.Equal("an excluded address", policy.Refuses(IPAddress.Parse("10.1.0.5"), ValidationTargetKind.Connection));
    }

    [Fact]
    public void Permits_anything_the_fixed_classes_allow_while_the_permit_list_is_empty()
    {
        ValidationTargetPolicy policy = ValidationTargets.Policy(new ValidationOptions
        {
            DeniedConnectionTargets = ["10.0.1.0/24"],
        });

        Assert.Null(policy.Refuses(IPAddress.Parse("198.51.100.1"), ValidationTargetKind.Connection));
        Assert.Null(policy.Refuses(IPAddress.Parse("2001:db8::1"), ValidationTargetKind.Connection));
    }

    [Fact]
    public void Refuses_an_address_outside_a_permit_list_that_is_not_empty()
    {
        ValidationTargetPolicy policy = ValidationTargets.Policy(new ValidationOptions
        {
            PermittedConnectionTargets = ["10.1.0.0/16", "198.51.100.0/24"],
        });

        Assert.Null(policy.Refuses(IPAddress.Parse("10.1.2.3"), ValidationTargetKind.Connection));
        Assert.Null(policy.Refuses(IPAddress.Parse("198.51.100.7"), ValidationTargetKind.Connection));
        Assert.Equal("an excluded address", policy.Refuses(IPAddress.Parse("10.2.2.3"), ValidationTargetKind.Connection));
    }

    [Fact]
    public void Refuses_an_address_of_a_family_a_permit_list_does_not_name()
    {
        // A permit list says "only these", and a range of one family covers no address of the
        // other, so a dual-stack network has to list both.
        ValidationTargetPolicy policy = ValidationTargets.Policy(new ValidationOptions
        {
            PermittedConnectionTargets = ["10.1.0.0/16"],
        });

        Assert.Equal("an excluded address", policy.Refuses(IPAddress.Parse("fd00::1"), ValidationTargetKind.Connection));
    }

    [Fact]
    public void Reads_a_range_whose_host_bits_are_set_as_the_range_holding_that_host()
    {
        ValidationTargetPolicy policy = ValidationTargets.Policy(new ValidationOptions
        {
            DeniedConnectionTargets = ["10.1.2.3/24"],
        });

        Assert.Equal("an excluded address", policy.Refuses(IPAddress.Parse("10.1.2.99"), ValidationTargetKind.Connection));
        Assert.Null(policy.Refuses(IPAddress.Parse("10.1.3.99"), ValidationTargetKind.Connection));
    }

    [Fact]
    public void Keeps_the_ranges_for_one_kind_of_target_away_from_the_other()
    {
        // The case ADR 0045 exists for: with Active Directory-integrated DNS the authoritative
        // name servers are the domain controllers, so a deployment keeps Validation off their
        // ports while still asking them for a TXT record.
        ValidationTargetPolicy policy = ValidationTargets.Policy(new ValidationOptions
        {
            DeniedConnectionTargets = ["10.0.1.0/24"],
        });

        Assert.Equal("an excluded address", policy.Refuses(IPAddress.Parse("10.0.1.5"), ValidationTargetKind.Connection));
        Assert.Null(policy.Refuses(IPAddress.Parse("10.0.1.5"), ValidationTargetKind.Query));
    }

    [Theory]
    [InlineData(nameof(ValidationOptions.DeniedConnectionTargets), ValidationTargetKind.Connection, "192.0.2.0/24")]
    [InlineData(nameof(ValidationOptions.PermittedConnectionTargets), ValidationTargetKind.Connection, "198.51.100.0/24")]
    [InlineData(nameof(ValidationOptions.DeniedQueryTargets), ValidationTargetKind.Query, "192.0.2.0/24")]
    [InlineData(nameof(ValidationOptions.PermittedQueryTargets), ValidationTargetKind.Query, "198.51.100.0/24")]
    public void Reads_the_ranges_again_when_the_setting_holding_them_changed(string setting, ValidationTargetKind kind, string value)
    {
        var options = new ValidationOptions();
        ValidationTargetPolicy policy = ValidationTargets.Policy(options);
        var address = IPAddress.Parse("192.0.2.10");

        Assert.Null(policy.Refuses(address, kind));

        switch (setting)
        {
            case nameof(ValidationOptions.DeniedConnectionTargets):
                options.DeniedConnectionTargets = [value];
                break;
            case nameof(ValidationOptions.PermittedConnectionTargets):
                options.PermittedConnectionTargets = [value];
                break;
            case nameof(ValidationOptions.DeniedQueryTargets):
                options.DeniedQueryTargets = [value];
                break;
            default:
                options.PermittedQueryTargets = [value];
                break;
        }

        Assert.Equal("an excluded address", policy.Refuses(address, kind));
    }

    [Fact]
    public void States_the_ranges_in_effect_once_rather_than_on_every_address_it_judges()
    {
        var logger = new RecordingLogger<ValidationTargetPolicy>();
        ValidationTargetPolicy policy = new(
            new StaticOptionsMonitor(new ValidationOptions { DeniedConnectionTargets = ["10.1.2.3/24"] }),
            logger,
            ValidationTargets.Host());

        policy.Refuses(IPAddress.Parse("198.51.100.1"), ValidationTargetKind.Connection);
        policy.Refuses(IPAddress.Parse("198.51.100.2"), ValidationTargetKind.Query);

        // Four lines, one per setting, and the range as the ACME Server understands it rather than
        // as it was typed — the normalization is visible instead of silent.
        Assert.Equal(4, logger.Messages.Count);
        Assert.Contains("Acme:Validation:DeniedConnectionTargets is in effect: 10.1.2.0/24.", logger.Messages);
        Assert.Contains("Acme:Validation:PermittedConnectionTargets is in effect: (none).", logger.Messages);
        Assert.Contains("Acme:Validation:DeniedQueryTargets is in effect: (none).", logger.Messages);
        Assert.Contains("Acme:Validation:PermittedQueryTargets is in effect: (none).", logger.Messages);
    }

    [Fact]
    public void Refuses_to_word_a_refusal_without_the_Identifier_even_for_an_address_it_would_reach_out_to()
    {
        ValidationTargetPolicy policy = new(
            new StaticOptionsMonitor(new ValidationOptions()),
            new RecordingLogger<ValidationTargetPolicy>(),
            ValidationTargets.Host());

        Assert.Equal(
            "identifier",
            Assert.Throws<ArgumentNullException>(() => policy.RefusalFor(null!, IPAddress.Parse("198.51.100.1"), ValidationTargetKind.Connection)).ParamName);
    }

    [Fact]
    public void Refuses_to_judge_no_Identifier()
    {
        Assert.Equal(
            "identifier",
            Assert.Throws<ArgumentNullException>(() => ValidationTargets.Policy().RefusalFor(null!)).ParamName);
    }

    [Fact]
    public void States_several_ranges_of_one_setting_as_a_comma_separated_list()
    {
        var logger = new RecordingLogger<ValidationTargetPolicy>();

        _ = new ValidationTargetPolicy(
            new StaticOptionsMonitor(new ValidationOptions { DeniedConnectionTargets = ["10.1.2.3/24", "fc00::/7"] }),
            logger,
            ValidationTargets.Host());

        Assert.Contains("Acme:Validation:DeniedConnectionTargets is in effect: 10.1.2.0/24, fc00::/7.", logger.Messages);
    }

    [Fact]
    public void States_nothing_where_the_Diagnostic_Log_is_not_listening()
    {
        var logger = new RecordingLogger<ValidationTargetPolicy>(enabled: false);

        _ = new ValidationTargetPolicy(new StaticOptionsMonitor(new ValidationOptions()), logger, ValidationTargets.Host());

        Assert.Empty(logger.Messages);
    }

    [Fact]
    public void Tells_an_operator_which_range_excluded_an_address_although_a_client_is_told_only_that_one_did()
    {
        var logger = new RecordingLogger<ValidationTargetPolicy>();
        ValidationTargetPolicy policy = new(
            new StaticOptionsMonitor(new ValidationOptions
            {
                DeniedConnectionTargets = ["10.0.1.0/24"],
                PermittedQueryTargets = ["10.9.0.0/16"],
            }),
            logger,
            ValidationTargets.Host());

        policy.Refuses(IPAddress.Parse("10.0.1.5"), ValidationTargetKind.Connection);
        policy.Refuses(IPAddress.Parse("10.0.1.5"), ValidationTargetKind.Query);

        Assert.Contains(
            "10.0.1.5 is excluded by Acme:Validation:DeniedConnectionTargets, which covers 10.0.1.0/24.",
            logger.Messages);
        Assert.Contains(
            "10.0.1.5 is excluded because Acme:Validation:PermittedQueryTargets does not cover it.",
            logger.Messages);

        // Per-address housekeeping, not transaction progress: Debug (docs/operations/diagnostic-log.md).
        Assert.All(
            logger.Entries.Where(entry => entry.Message.Contains("is excluded", StringComparison.Ordinal)),
            entry => Assert.Equal(LogLevel.Debug, entry.Level));
        Assert.Equal(2, logger.Entries.Count(entry => entry.Message.Contains("is excluded", StringComparison.Ordinal)));
        Assert.All(
            logger.Entries.Where(entry => entry.Message.Contains("is in effect", StringComparison.Ordinal)),
            entry => Assert.Equal(LogLevel.Information, entry.Level));
    }

    [Fact]
    public void Tells_a_client_that_an_Identifier_naming_an_address_is_one_it_will_not_connect_to()
    {
        Identifier identifier = new(IdentifierType.Ip, "127.0.0.1");

        Assert.Equal(
            "'127.0.0.1' is a loopback address, which this ACME Server does not validate against.",
            ValidationTargets.Policy().RefusalFor(identifier));
    }

    [Fact]
    public void Judges_an_Identifier_naming_an_IPv4_mapped_address_by_the_IPv4_address_it_stands_for()
    {
        // The Identifier keeps the spelling it was sent in; the decision does not.
        ValidationTargetPolicy policy = ValidationTargets.Policy(new ValidationOptions
        {
            DeniedConnectionTargets = ["10.0.0.0/8"],
        });

        Assert.Equal(
            "'::ffff:127.0.0.1' is a loopback address, which this ACME Server does not validate against.",
            policy.RefusalFor(new Identifier(IdentifierType.Ip, "::ffff:127.0.0.1")));
        Assert.Equal(
            "'::ffff:10.0.0.1' is an excluded address, which this ACME Server does not validate against.",
            policy.RefusalFor(new Identifier(IdentifierType.Ip, "::ffff:10.0.0.1")));
        Assert.Null(policy.RefusalFor(new Identifier(IdentifierType.Ip, "::ffff:192.0.2.10")));
    }

    [Fact]
    public void Tells_a_client_no_more_than_that_an_address_was_excluded_by_a_range()
    {
        // Which list matched is the deployment's configuration, which the Account has no use for.
        Identifier identifier = new(IdentifierType.Ip, "10.0.1.5");
        ValidationTargetPolicy policy = ValidationTargets.Policy(new ValidationOptions
        {
            DeniedConnectionTargets = ["10.0.1.0/24"],
        });

        Assert.Equal(
            "'10.0.1.5' is an excluded address, which this ACME Server does not validate against.",
            policy.RefusalFor(identifier));
    }

    [Fact]
    public void Judges_an_Identifier_naming_an_address_as_a_Connection_Target()
    {
        // No Challenge type that queries a name server proves control of an ip Identifier, so the
        // ranges for Query Targets have nothing to say about an Order for one.
        Identifier identifier = new(IdentifierType.Ip, "10.0.1.5");
        ValidationTargetPolicy policy = ValidationTargets.Policy(new ValidationOptions
        {
            DeniedQueryTargets = ["10.0.1.0/24"],
        });

        Assert.Null(policy.RefusalFor(identifier));
    }

    [Fact]
    public void Tells_a_client_what_a_DNS_name_resolved_to_when_that_is_what_it_will_not_connect_to()
    {
        // The Account's own DNS record, so this tells it nothing it did not publish itself.
        Identifier identifier = new(IdentifierType.Dns, "www.example.test");

        Assert.Equal(
            "www.example.test resolves to 127.0.0.1, which is a loopback address; this ACME Server "
                + "does not validate against it.",
            ValidationTargets.Policy().RefusalFor(identifier, IPAddress.Loopback, ValidationTargetKind.Connection));
    }

    [Theory]
    [InlineData("192.0.2.10")]
    [InlineData("::ffff:192.0.2.10")]
    [InlineData("2001:db8::10")]
    public void Refuses_every_address_of_its_own_host_as_a_Connection_Target(string address)
    {
        // ADR 0044: the host's own addresses are a fixed class, so no permit list re-admits them.
        ValidationTargetPolicy policy = ValidationTargets.Policy(
            new ValidationOptions { PermittedConnectionTargets = ["192.0.2.0/24", "2001:db8::/32"] },
            "192.0.2.10", "2001:db8::10", "fe80::1234%9");

        Assert.Equal(
            "an address of the ACME Server's own host",
            policy.Refuses(IPAddress.Parse(address), ValidationTargetKind.Connection));
    }

    [Fact]
    public void Words_the_refusal_of_an_Identifier_leading_to_its_own_host_like_the_loopback_one()
    {
        ValidationTargetPolicy policy = ValidationTargets.Policy(new ValidationOptions(), "192.0.2.10");

        Assert.Equal(
            "'192.0.2.10' is an address of the ACME Server's own host, which this ACME Server does not validate against.",
            policy.RefusalFor(new Identifier(IdentifierType.Ip, "192.0.2.10")));
        Assert.Equal(
            "www.example.test resolves to 192.0.2.10, which is an address of the ACME Server's own host; this ACME Server does not validate against it.",
            policy.RefusalFor(
                new Identifier(IdentifierType.Dns, "www.example.test"),
                IPAddress.Parse("192.0.2.10"),
                ValidationTargetKind.Connection));
    }

    [Fact]
    public void Still_names_a_link_local_address_of_its_own_host_as_link_local()
    {
        ValidationTargetPolicy policy = ValidationTargets.Policy(new ValidationOptions(), "fe80::1234%9");

        Assert.Equal("a link-local address", policy.Refuses(IPAddress.Parse("fe80::1234%6"), ValidationTargetKind.Connection));
    }

    [Fact]
    public void Leaves_a_name_server_on_its_own_host_to_the_deployment_s_query_ranges()
    {
        // A name server is asked one DNS question on port 53, and a zone served from the same
        // machine is a legitimate deployment; DeniedQueryTargets is how one that is not says so.
        string[] own = ["192.0.2.10"];

        Assert.Null(ValidationTargets.Policy(new ValidationOptions(), own).Refuses(IPAddress.Parse("192.0.2.10"), ValidationTargetKind.Query));
        Assert.Equal(
            "an excluded address",
            ValidationTargets.Policy(new ValidationOptions { DeniedQueryTargets = ["192.0.2.10/32"] }, own)
                .Refuses(IPAddress.Parse("192.0.2.10"), ValidationTargetKind.Query));
    }

    [Fact]
    public void Does_not_refuse_the_address_of_a_neighbour()
    {
        ValidationTargetPolicy policy = ValidationTargets.Policy(new ValidationOptions(), "192.0.2.10");

        Assert.Null(policy.Refuses(IPAddress.Parse("192.0.2.11"), ValidationTargetKind.Connection));
    }
    [Fact]
    public void Rules_nothing_out_for_an_Identifier_whose_address_is_not_known_yet()
    {
        // What a DNS name resolves to is known when the Challenge is attempted, not when the Order
        // is placed, so an Order for a name is never refused here.
        Assert.Null(ValidationTargets.Policy().RefusalFor(new Identifier(IdentifierType.Dns, "www.example.test")));
    }

    [Fact]
    public void Rules_nothing_out_for_an_address_it_will_connect_to()
    {
        Identifier identifier = new(IdentifierType.Ip, "192.0.2.10");
        ValidationTargetPolicy policy = ValidationTargets.Policy();

        Assert.Null(policy.RefusalFor(identifier));
        Assert.Null(policy.RefusalFor(identifier, IPAddress.Parse("192.0.2.10"), ValidationTargetKind.Connection));
    }
}
