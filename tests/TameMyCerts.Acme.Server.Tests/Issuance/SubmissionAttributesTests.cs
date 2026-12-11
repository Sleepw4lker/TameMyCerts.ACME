using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Server.Issuance;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Server.Tests.Issuance;

public sealed class SubmissionAttributesTests
{
    private static IReadOnlyList<RequestAttributeEntry> Build(bool recordClient, string? predecessor) =>
        SubmissionAttributes.Build(
            recordClient,
            "203.0.113.10",
            "certbot/2.9.0",
            "https://acme.contoso.com/acme/account/a1",
            "https://acme.contoso.com/acme/order/o1",
            "corr-1",
            "http-01",
            predecessor,
            "1.2.3");

    [Fact]
    public void Every_attribute_is_sent_in_a_fixed_order()
    {
        Assert.Equal(
            [
                "TmcAcmeClientIp:203.0.113.10",
                "TmcAcmeClientUserAgent:certbot/2.9.0",
                "TmcAcmeAccount:https://acme.contoso.com/acme/account/a1",
                "TmcAcmeOrder:https://acme.contoso.com/acme/order/o1",
                "TmcAcmeCorrelationId:corr-1",
                "TmcAcmeValidations:http-01",
                "TmcAcmeReplaces:0A1B",
                "TmcAcmeServerVersion:1.2.3",
            ],
            Build(recordClient: true, predecessor: "0A1B").Select(attribute => attribute.Line));
    }

    [Fact]
    public void The_setting_leaves_out_exactly_the_two_attributes_that_identify_the_client_and_nothing_else()
    {
        string[] names = [.. Build(recordClient: false, predecessor: "0A1B").Select(attribute => attribute.Name)];

        Assert.Equal(
            [
                RequestAttributeNames.Account,
                RequestAttributeNames.Order,
                RequestAttributeNames.CorrelationId,
                RequestAttributeNames.Validations,
                RequestAttributeNames.Replaces,
                RequestAttributeNames.ServerVersion,
            ],
            names);
    }

    [Fact]
    public void An_Order_that_names_no_Predecessor_Certificate_sends_no_replaces_attribute()
    {
        Assert.DoesNotContain(Build(recordClient: true, predecessor: null), attribute => attribute.Name == RequestAttributeNames.Replaces);
    }

    [Fact]
    public void Validation_lists_the_position_of_each_name_under_the_Challenge_type_that_proved_it_and_unknown_for_a_name_with_none()
    {
        Order order = new()
        {
            Id = "o1",
            AccountId = "a1",
            IdentifierSetHash = TestHashes.LowercaseHex("h"),
            CreatedAtUtc = DateTime.UnixEpoch,
            ExpiresAtUtc = DateTime.UnixEpoch,
            Authorizations =
            [
                Authorization("z1", "www.example.test"),
                Authorization("z2", "api.example.test"),
                Authorization("z3", "other.example.test"),
            ],
        };

        string described = SubmissionAttributes.DescribeValidation(
            order,
            new Dictionary<string, string> { ["z1"] = "http-01", ["z2"] = "dns-01" });

        // Positions in "dns:api.example.test dns:other.example.test dns:www.example.test".
        Assert.Equal("dns-01=1 http-01=3 unknown=2", described);
    }

    [Fact]
    public void Validations_lists_each_Challenge_type_once_sorted_and_without_names()
    {
        Order order = new()
        {
            Id = "o1",
            AccountId = "a1",
            IdentifierSetHash = TestHashes.LowercaseHex("h"),
            CreatedAtUtc = DateTime.UnixEpoch,
            ExpiresAtUtc = DateTime.UnixEpoch,
            Authorizations =
            [
                Authorization("z1", "www.example.test"),
                Authorization("z2", "api.example.test"),
                Authorization("z3", "other.example.test"),
                Authorization("z4", "unproved.example.test"),
            ],
        };

        string described = SubmissionAttributes.DescribeTypes(
            order,
            new Dictionary<string, string> { ["z1"] = "http-01", ["z2"] = "dns-01", ["z3"] = "dns-01" });

        Assert.Equal("dns-01,http-01,unknown", described);
    }

    private static Authorization Authorization(string id, string name) => new()
    {
        CreatedAtUtc = DateTime.UnixEpoch,
        Id = id,
        AccountId = "a1",
        IdentifierType = IdentifierType.Dns,
        IdentifierValue = name,
        ExpiresAtUtc = DateTime.UnixEpoch,
    };
}
