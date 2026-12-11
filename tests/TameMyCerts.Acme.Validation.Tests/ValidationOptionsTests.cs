using System.Net;
using TameMyCerts.Acme.Domain;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// The parsing a consumer does on a value the validator has already passed. A value it refused
/// never arrives: the start refuses it, and a reload that fails validation keeps the previous
/// values (ADR 0059). Were one to arrive anyway, the consumer throws rather than guesses.
/// </summary>
public sealed class ValidationOptionsTests
{
    private static readonly string[] s_implemented = ["dns-01", "http-01", "tls-alpn-01"];

    [Fact]
    public void Parses_the_offered_challenge_types_the_validator_passed()
    {
        IReadOnlySet<string> types = ValidationOptions.ParseChallengeTypes(["DNS-01", "tls-alpn-01"], s_implemented);

        Assert.Equal(["dns-01", "tls-alpn-01"], types.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Throws_rather_than_guesses_at_an_offer_the_validator_would_have_refused()
    {
        InvalidOperationException failure = Assert.Throws<InvalidOperationException>(
            () => ValidationOptions.ParseChallengeTypes(["dns-01", "htp-01"], s_implemented));

        Assert.Equal(
            "Acme:Validation:OfferedChallengeTypes: 'htp-01' is not a challenge type this ACME Server implements; "
                + "it implements dns-01, http-01, tls-alpn-01.",
            failure.Message);
    }

    [Fact]
    public void Parses_the_ranges_the_validator_passed()
    {
        IReadOnlyList<IPNetwork> networks = NetworkRangeList.Parse(["10.0.0.0/8", "fc00::/7"], "Acme:Validation:DeniedConnectionTargets");

        Assert.Equal([IPNetwork.Parse("10.0.0.0/8"), IPNetwork.Parse("fc00::/7")], networks);
    }

    [Fact]
    public void Throws_rather_than_guesses_at_a_range_the_validator_would_have_refused()
    {
        InvalidOperationException failure = Assert.Throws<InvalidOperationException>(
            () => NetworkRangeList.Parse(["10.1/16"], "Acme:Validation:DeniedConnectionTargets"));

        Assert.Equal(
            "Acme:Validation:DeniedConnectionTargets: '10.1/16' is not a CIDR range; write the network address in full, as '10.1.0.0/16'.",
            failure.Message);
    }
}
