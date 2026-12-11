using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Server.Protocol;

namespace TameMyCerts.Acme.Server.Tests.Protocol;

/// <summary>The shape checks of a newOrder payload's optional members, at their bounds.</summary>
public sealed class NewOrderRequestTests
{
    [Fact]
    public void A_profile_of_exactly_the_longest_cn_Active_Directory_allows_is_read()
    {
        string longest = new('a', NewOrderRequest.MaximumProfileLength);

        bool read = new NewOrderRequest { Profile = longest }.TryReadProfile(out string? profile, out AcmeProblem? problem);

        Assert.True(read);
        Assert.Equal(longest, profile);
        Assert.Null(problem);
    }

    [Fact]
    public void A_replaces_field_that_is_not_a_certificate_identifier_is_refused_with_what_RFC_9773_asks_for()
    {
        bool read = new NewOrderRequest { Replaces = "not-an-identifier" }.TryReadReplaces(out ReplacementClaim? claim, out AcmeProblem? problem);

        Assert.False(read);
        Assert.Null(claim);
        Assert.Equal(
            "The replaces field is not a certificate identifier: RFC 9773 §4.1 asks for the base64url of the "
                + "certificate's authority key identifier, a dot, and the base64url of its serial number, neither padded.",
            problem!.Detail);
    }

    [Fact]
    public void An_identifiers_array_holding_null_is_refused_with_what_RFC_8555_asks_for()
    {
        bool read = new NewOrderRequest { Identifiers = [null] }.TryReadIdentifiers(out IReadOnlyList<Identifier>? identifiers, out AcmeProblem? problem);

        Assert.False(read);
        Assert.Null(identifiers);
        Assert.Equal(AcmeProblemTypes.Malformed, problem!.Type);
        Assert.Equal("Every entry of 'identifiers' must be an identifier object, not null.", problem.Detail);
    }

    [Fact]
    public void The_identifier_maximum_counts_the_Identifiers_left_after_duplicates_are_removed()
    {
        List<IdentifierRequest?> hundred = [.. Enumerable.Range(1, Order.MaximumIdentifiers)
            .Select(index => new IdentifierRequest { Type = "dns", Value = $"host{index}.example.test" })];

        bool collapsed = new NewOrderRequest { Identifiers = [.. hundred, new IdentifierRequest { Type = "dns", Value = "HOST1.example.test" }] }
            .TryReadIdentifiers(out IReadOnlyList<Identifier>? identifiers, out AcmeProblem? problem);
        bool tooMany = new NewOrderRequest { Identifiers = [.. hundred, new IdentifierRequest { Type = "dns", Value = "host101.example.test" }] }
            .TryReadIdentifiers(out IReadOnlyList<Identifier>? refused, out AcmeProblem? tooManyProblem);

        Assert.True(collapsed);
        Assert.Null(problem);
        Assert.Equal(Order.MaximumIdentifiers, identifiers!.Count);
        Assert.False(tooMany);
        Assert.Null(refused);
        Assert.Equal(AcmeProblemTypes.Malformed, tooManyProblem!.Type);
        Assert.Equal("An order may name at most 100 identifiers.", tooManyProblem.Detail);
    }

    [Fact]
    public void A_certificate_identifier_of_exactly_the_longest_length_an_Order_holds_is_read()
    {
        // 84 and 43 characters of base64url around the dot: 128, the most the Order stores.
        string longest = new string('A', 84) + "." + new string('A', 43);
        Assert.Equal(Order.MaximumReplacesLength, longest.Length);

        Assert.True(RenewalInformationCertificateId.TryParse(longest, out RenewalInformationCertificateId? id));
        Assert.Equal(new string('0', 126), id.IssuerKeyIdentifier);
        Assert.False(RenewalInformationCertificateId.TryParse(longest + "A", out _));
    }
}
