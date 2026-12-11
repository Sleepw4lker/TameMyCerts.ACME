using TameMyCerts.Acme.Domain.Orders;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// The Challenge Offer for an Identifier: the validators in the build (ADR 0008), narrowed to what
/// the deployment offers (ADR 0053), narrowed to what can prove the Identifier's kind.
/// </summary>
public sealed class ChallengeOfferingTests
{
    private static readonly Identifier s_name = new(IdentifierType.Dns, "www.example.test");
    private static readonly Identifier s_wildcard = new(IdentifierType.Dns, "*.example.test");

    private static readonly IChallengeValidator[] s_validators =
    [
        new StubValidator("tls-alpn-01", supportsWildcards: false),
        new StubValidator("http-01", supportsWildcards: false),
        new StubValidator("dns-01", supportsWildcards: true),
    ];

    [Fact]
    public void Offers_every_validator_that_can_prove_the_Identifier_in_a_stable_order_by_default()
    {
        ChallengeOffering offering = new(s_validators, ChallengeOffers.Every("dns-01", "http-01", "tls-alpn-01"));

        Assert.Equal(["dns-01", "http-01", "tls-alpn-01"], offering.TypesFor(s_name));
        Assert.Equal(["dns-01"], offering.TypesFor(s_wildcard));
    }

    [Fact]
    public void Offers_only_what_the_deployment_offers()
    {
        ChallengeOffering offering = new(
            s_validators,
            ChallengeOffers.Of(new ValidationOptions { OfferedChallengeTypes = ["http-01", "tls-alpn-01"] }, "dns-01", "http-01", "tls-alpn-01"));

        Assert.Equal(["http-01", "tls-alpn-01"], offering.TypesFor(s_name));
        Assert.Empty(offering.TypesFor(s_wildcard));
    }

    [Fact]
    public void A_Challenge_already_offered_is_still_performed_by_its_validator_after_its_type_is_withheld()
    {
        // The offer is decided when the Authorization is created. A client that was offered
        // http-01 last week, and answers it today, is not refused for a setting changed in between.
        ChallengeOffering offering = new(
            s_validators,
            ChallengeOffers.Of(new ValidationOptions { OfferedChallengeTypes = ["dns-01"] }, "dns-01", "http-01", "tls-alpn-01"));

        Assert.Equal("http-01", offering.ValidatorFor("http-01").Type);
    }

    [Fact]
    public void Refuses_to_name_a_validator_for_a_type_the_build_does_not_implement()
    {
        ChallengeOffering offering = new(s_validators, ChallengeOffers.Every("dns-01", "http-01", "tls-alpn-01"));

        Assert.Throws<InvalidOperationException>(() => offering.ValidatorFor("dns-persist-01"));
    }

    private sealed class StubValidator(string type, bool supportsWildcards) : IChallengeValidator
    {
        public string Type => type;

        public bool Supports(Identifier identifier) => supportsWildcards || !identifier.IsWildcard;

        public Task<ChallengeValidationOutcome> ValidateAsync(ChallengeValidationRequest request, CancellationToken cancellationToken) =>
            throw new NotSupportedException();
    }
}
