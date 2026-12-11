using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain.Orders;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// The issuer domain names advertised for <c>dns-persist-01</c>: 1 to 10 lowercase A-labels from
/// <c>Acme:Validation:DnsPersistIssuerDomainNames</c>, or the host of the base URL.
/// </summary>
public sealed class DnsPersistIssuersTests
{
    private static readonly string[] s_implemented = ["dns-01", "dns-persist-01"];

    private static DnsPersistIssuers Issuers(string[]? setting, string baseUrl, string[]? offered = null)
    {
        ValidationOptions options = new() { DnsPersistIssuerDomainNames = setting, OfferedChallengeTypes = offered };

        return new DnsPersistIssuers(
            new StaticOptionsMonitor(options),
            new StubServerUrls(baseUrl),
            ChallengeOffers.Of(options, s_implemented));
    }

    [Theory]
    [InlineData("https://acme.contoso.test/", "acme.contoso.test")]
    [InlineData("https://ACME.Contoso.Test:8443/prefix/", "acme.contoso.test")]
    [InlineData("https://bücher.example/", "xn--bcher-kva.example")]
    public void Defaults_to_the_host_of_the_base_URL_as_a_lowercase_A_label(string baseUrl, string expected)
    {
        Assert.Equal([expected], Issuers(null, baseUrl).Names);
    }

    [Theory]
    [InlineData("https://192.0.2.10/")]
    [InlineData("https://[2001:db8::10]/")]
    public void Has_no_default_when_the_base_URL_is_an_IP_address(string baseUrl)
    {
        Assert.False(DnsPersistIssuers.TryResolve(null, baseUrl, out IReadOnlyList<string> names, out string? failure));
        Assert.Empty(names);
        Assert.Equal("is required when the base URL's host is an IP address, because there is no name to default to.", failure);
        Assert.Empty(Issuers(null, baseUrl).Names);
    }

    [Fact]
    public void Has_no_default_when_the_base_URL_cannot_be_read()
    {
        // The settings check of Acme:BaseUrl refuses such a value; this only makes sure that no
        // name is made up from it in the meantime.
        Assert.False(DnsPersistIssuers.TryResolve(null, "acme.contoso.test", out IReadOnlyList<string> names, out _));
        Assert.Empty(names);
    }

    [Fact]
    public void Reads_the_configured_names_counting_a_repeated_one_once()
    {
        Assert.Equal(
            ["pki-1.contoso.test", "contoso.test"],
            Issuers(["pki-1.contoso.test", "contoso.test", "pki-1.contoso.test"], "https://acme.contoso.test/").Names);
    }

    [Fact]
    public void Accepts_ten_names_and_refuses_eleven()
    {
        string[] ten = [.. Enumerable.Range(1, 10).Select(number => $"ca{number}.contoso.test")];
        string[] eleven = [.. ten, "ca11.contoso.test"];

        Assert.True(DnsPersistIssuers.TryResolve(ten, "https://acme.contoso.test/", out IReadOnlyList<string> names, out _));
        Assert.Equal(10, names.Count);
        Assert.False(DnsPersistIssuers.TryResolve(eleven, "https://acme.contoso.test/", out _, out string? failure));
        Assert.Equal("lists 11 names; 1 to 10 are required, or remove the setting for the host of the base URL.", failure);
    }

    [Theory]
    [InlineData("Contoso.Test")]
    [InlineData("contoso.test.")]
    [InlineData("bücher.example")]
    [InlineData("-contoso.test")]
    [InlineData("contoso-.test")]
    [InlineData("contoso..test")]
    [InlineData("contoso_x.test")]
    [InlineData("contoso!x.test")]
    [InlineData("https://contoso.test")]
    [InlineData("*.contoso.test")]
    public void Refuses_a_name_that_is_not_a_lowercase_A_label_without_a_trailing_dot(string name)
    {
        Assert.False(DnsPersistIssuers.TryResolve(["fine.contoso.test", name], "https://acme.contoso.test/", out _, out string? failure));
        Assert.Equal($"'{name}' is not a lowercase A-label domain name without a trailing dot.", failure);
    }

    [Theory]
    [InlineData("xn--a")]
    [InlineData("xn--zz.example")]
    [InlineData("192.0.2.1")]
    public void Refuses_a_name_that_an_Identifier_of_type_dns_could_not_be(string name)
    {
        // An issuer domain name is a DNS name like any an Order names: an A-label that is not valid
        // Punycode, or a dotted quad, is not one, whatever its characters.
        Assert.False(Identifier.Parse("dns", name).IsValid);
        Assert.False(DnsPersistIssuers.TryResolve([name], "https://acme.contoso.test/", out IReadOnlyList<string> names, out string? failure));
        Assert.Empty(names);
        Assert.Equal($"'{name}' is not a lowercase A-label domain name without a trailing dot.", failure);
    }

    [Theory]
    [InlineData("https://xn--zz.example/", "xn--zz.example")]
    [InlineData("https://contoso_x.test/", "contoso_x.test")]
    [InlineData("https://acme.contoso.test./", "acme.contoso.test.")]
    public void Has_no_default_when_the_host_of_the_base_URL_is_not_an_issuer_domain_name(string baseUrl, string host)
    {
        // The default is held to the same rule as a configured name: the URL parser accepts hosts
        // that no DNS record may name.
        Assert.False(DnsPersistIssuers.TryResolve(null, baseUrl, out IReadOnlyList<string> names, out string? failure));
        Assert.Empty(names);
        Assert.Equal(
            $"is required because the base URL's host '{host}' is not a lowercase A-label domain name without a trailing dot, so there is no name to default to.",
            failure);
        Assert.Empty(Issuers(null, baseUrl).Names);
    }

    [Fact]
    public void Refuses_a_label_longer_than_63_characters_and_a_name_longer_than_253()
    {
        string longLabel = new string('a', 64) + ".test";
        string longName = string.Join('.', Enumerable.Repeat(new string('a', 60), 5)) + ".test";

        Assert.False(DnsPersistIssuers.TryResolve([longLabel], "https://acme.contoso.test/", out _, out _));
        Assert.False(DnsPersistIssuers.TryResolve([longName], "https://acme.contoso.test/", out _, out _));
        Assert.True(DnsPersistIssuers.TryResolve([new string('a', 63) + ".test"], "https://acme.contoso.test/", out _, out _));
    }

    [Fact]
    public void Is_offered_only_when_the_deployment_lists_the_challenge()
    {
        Assert.False(Issuers(null, "https://acme.contoso.test/").IsOffered);
        Assert.False(Issuers(null, "https://acme.contoso.test/", ["dns-01"]).IsOffered);
        Assert.True(Issuers(null, "https://acme.contoso.test/", ["dns-01", "dns-persist-01"]).IsOffered);
    }

    [Fact]
    public void Follows_the_setting_when_it_changes()
    {
        ValidationOptions options = new();
        DnsPersistIssuers issuers = new(
            new StaticOptionsMonitor(options),
            new StubServerUrls("https://acme.contoso.test/"),
            ChallengeOffers.Of(options, s_implemented));

        Assert.Equal(["acme.contoso.test"], issuers.Names);

        options.DnsPersistIssuerDomainNames = ["contoso.test"];

        Assert.Equal(["contoso.test"], issuers.Names);
    }

    [Fact]
    public void Is_refused_by_the_settings_check_when_the_challenge_is_offered_without_a_name_to_advertise()
    {
        ValidationOptionsValidator validator = new(
            s_implemented.Select(name => new ImplementedChallengeType(name)),
            new StubServerUrls("https://192.0.2.10/"));

        ValidateOptionsResult withoutName = validator.Validate(null, new ValidationOptions { OfferedChallengeTypes = ["dns-persist-01"] });
        ValidateOptionsResult notOffered = validator.Validate(null, new ValidationOptions());
        ValidateOptionsResult withName = validator.Validate(
            null,
            new ValidationOptions { OfferedChallengeTypes = ["dns-persist-01"], DnsPersistIssuerDomainNames = ["contoso.test"] });
        ValidateOptionsResult badName = validator.Validate(null, new ValidationOptions { DnsPersistIssuerDomainNames = ["Contoso.Test"] });

        Assert.Equal(
            "Acme:Validation:DnsPersistIssuerDomainNames is required when the base URL's host is an IP address, because there is no name to default to.",
            Assert.Single(withoutName.Failures!));
        Assert.True(notOffered.Succeeded);
        Assert.True(withName.Succeeded);
        Assert.Equal(
            "Acme:Validation:DnsPersistIssuerDomainNames 'Contoso.Test' is not a lowercase A-label domain name without a trailing dot.",
            Assert.Single(badName.Failures!));
    }

    [Theory]
    [InlineData("https://acme.contoso.test/")]
    [InlineData("https://xn--bcher-kva.example:8443/pki/acme/")]
    [InlineData("https://acme.contoso.test/a%3Bb/")]
    public void Lets_the_settings_check_pass_a_base_URL_whose_hash_prefix_a_draft_03_client_accepts(string baseUrl)
    {
        ValidationOptionsValidator validator = new(
            s_implemented.Select(name => new ImplementedChallengeType(name)),
            new StubServerUrls(baseUrl));

        Assert.True(validator.Validate(null, new ValidationOptions { OfferedChallengeTypes = ["dns-persist-01"] }).Succeeded);
    }

    [Theory]
    [InlineData("https://bücher.example/", "https://bücher.example/acme/account-hash/")]
    [InlineData("https://acme.contoso.test/a;b/", "https://acme.contoso.test/a;b/acme/account-hash/")]
    public void Refuses_a_base_URL_whose_hash_prefix_a_draft_03_client_must_refuse_while_the_challenge_is_offered(string baseUrl, string prefix)
    {
        // Draft -03 section 4.1 item 3: a client "MUST verify that accountHashPrefix ... contains
        // only octets allowed by the value production of [RFC8659], Section 4.2" and "only % and
        // characters in the reserved and unreserved sets of [RFC3986]"; otherwise "dns-persist-01
        // is unavailable at that CA". A Unicode host reaches the prefix as it is written.
        ValidationOptionsValidator validator = new(
            s_implemented.Select(name => new ImplementedChallengeType(name)),
            new StubServerUrls(baseUrl));

        ValidateOptionsResult offered = validator.Validate(
            null,
            new ValidationOptions { OfferedChallengeTypes = ["dns-persist-01"], DnsPersistIssuerDomainNames = ["contoso.test"] });
        ValidateOptionsResult notOffered = validator.Validate(null, new ValidationOptions { DnsPersistIssuerDomainNames = ["contoso.test"] });

        Assert.Equal(
            $"Acme:BaseUrl gives the dns-persist-01 account hash prefix '{prefix}', which a client must refuse: it may hold " +
            "only ASCII letters, digits and the characters - . _ ~ % : / ? # [ ] @ ! $ & ' ( ) * + , = (draft-ietf-acme-dns-persist-03 " +
            "section 4.1). Write an internationalized host name in its A-label form (xn--) and leave semicolons out of the path.",
            Assert.Single(offered.Failures!));
        Assert.True(notOffered.Succeeded);
    }

    [Fact]
    public void Does_not_offer_the_challenge_by_default_but_offers_it_when_listed()
    {
        // ADR 0053: a type that creates a standing authorization is offered only when listed.
        Assert.True(ValidationOptions.TryParseChallengeTypes(null, s_implemented, out IReadOnlySet<string> byDefault, out _));
        Assert.True(ValidationOptions.TryParseChallengeTypes(["dns-01", "DNS-PERSIST-01"], s_implemented, out IReadOnlySet<string> listed, out _));

        Assert.Equal(["dns-01"], byDefault);
        Assert.Equal(["dns-01", "dns-persist-01"], listed.Order(StringComparer.Ordinal));
        Assert.Null(new ValidationOptions().DnsPersistIssuerDomainNames);
    }
}
