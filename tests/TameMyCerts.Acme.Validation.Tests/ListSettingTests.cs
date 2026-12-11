using System.Globalization;
using System.Net;
using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// Each list setting of <c>Acme:Validation</c> against the table the configuration reference gives
/// (ADR 0118): a missing key is the built-in default, an empty list is the literal empty list or a
/// refusal where that means nothing, an empty entry is refused, and a repetition and a case variant
/// read as they always have.
/// </summary>
public sealed class ListSettingTests
{
    private static readonly string[] s_implemented = ["dns-01", "dns-persist-01", "http-01", "tls-alpn-01"];

    private static readonly string[] s_rangeSettings =
    [
        nameof(ValidationOptions.DeniedConnectionTargets),
        nameof(ValidationOptions.PermittedConnectionTargets),
        nameof(ValidationOptions.DeniedQueryTargets),
        nameof(ValidationOptions.PermittedQueryTargets),
    ];

    public static TheoryData<string> RangeSettings => [.. s_rangeSettings];

    private static ValidateOptionsResult Validate(ValidationOptions options) =>
        new ValidationOptionsValidator(s_implemented.Select(type => new ImplementedChallengeType(type)), new StubServerUrls()).Validate(null, options);

    private static ValidationOptions WithRanges(string setting, string[]? ranges)
    {
        ValidationOptions options = new();
        typeof(ValidationOptions).GetProperty(setting)!.SetValue(options, ranges);

        return options;
    }

    private static string Delays(string[]? configured)
    {
        Assert.True(Validate(new ValidationOptions { RetryDelays = configured }).Succeeded);
        Assert.True(ValidationOptions.TryParseRetryDelays(configured ?? ValidationOptions.DefaultRetryDelays, out IReadOnlyList<TimeSpan> delays, out _));

        return string.Join(',', delays.Select(delay => delay.ToString("c", CultureInfo.InvariantCulture)));
    }

    [Fact]
    public void Retry_delays_missing_are_the_two_default_ones()
    {
        Assert.Equal("00:00:05,00:00:15", Delays(null));
    }

    [Fact]
    public void Retry_delays_empty_are_no_retries()
    {
        Assert.Equal(string.Empty, Delays([]));
    }

    [Fact]
    public void Retry_delays_are_read_one_delay_per_entry_and_a_repeated_one_is_a_retry_more()
    {
        Assert.Equal("00:00:05", Delays(["00:00:05"]));
        Assert.Equal("00:00:05,00:00:15", Delays(["00:00:05", "00:00:15"]));
        Assert.Equal("00:00:05,00:00:05", Delays(["00:00:05", "00:00:05"]));
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("soon")]
    public void Retry_delays_refuse_an_empty_or_unreadable_entry_naming_it(string entry)
    {
        ValidateOptionsResult result = Validate(new ValidationOptions { RetryDelays = ["00:00:05", entry] });

        Assert.Equal($"Acme:Validation:RetryDelays: '{entry}' is not a non-negative hh:mm:ss delay.", Assert.Single(result.Failures!));
    }

    [Theory]
    [MemberData(nameof(RangeSettings))]
    public void A_range_list_missing_is_no_rule_of_the_deployment_s_own(string setting)
    {
        Assert.Null(typeof(ValidationOptions).GetProperty(setting)!.GetValue(new ValidationOptions()));
        Assert.True(Validate(WithRanges(setting, null)).Succeeded);
    }

    [Theory]
    [InlineData(nameof(ValidationOptions.DeniedConnectionTargets))]
    [InlineData(nameof(ValidationOptions.DeniedQueryTargets))]
    public void A_deny_list_empty_denies_nothing(string setting)
    {
        Assert.True(Validate(WithRanges(setting, [])).Succeeded);
    }

    [Theory]
    [InlineData(nameof(ValidationOptions.PermittedConnectionTargets))]
    [InlineData(nameof(ValidationOptions.PermittedQueryTargets))]
    public void An_allow_list_empty_is_refused_because_it_would_permit_no_address(string setting)
    {
        ValidateOptionsResult result = Validate(WithRanges(setting, []));

        Assert.Equal(
            $"Acme:Validation:{setting}: permits no address; remove the setting for no restriction.",
            Assert.Single(result.Failures!));
    }

    [Theory]
    [MemberData(nameof(RangeSettings))]
    public void A_range_list_is_read_one_range_per_entry(string setting)
    {
        Assert.True(Validate(WithRanges(setting, ["192.0.2.0/24"])).Succeeded);
        Assert.True(Validate(WithRanges(setting, ["192.0.2.0/24", "2001:db8::/32"])).Succeeded);
        Assert.Equal(
            [IPNetwork.Parse("192.0.2.0/24"), IPNetwork.Parse("2001:db8::/32")],
            NetworkRangeList.Parse(["192.0.2.0/24", "2001:db8::/32"], setting));
    }

    [Theory]
    [MemberData(nameof(RangeSettings))]
    public void A_range_list_takes_a_repeated_range_and_an_IPv6_range_in_capitals_as_written(string setting)
    {
        Assert.True(Validate(WithRanges(setting, ["192.0.2.0/24", "192.0.2.0/24", "FC00::/7"])).Succeeded);
        Assert.Equal(IPNetwork.Parse("fc00::/7"), NetworkRangeList.Parse(["FC00::/7"], setting)[0]);
    }

    [Theory]
    [MemberData(nameof(RangeSettings))]
    public void A_range_list_refuses_an_empty_or_unreadable_entry_naming_it(string setting)
    {
        foreach (string entry in new[] { string.Empty, " ", "nonsense" })
        {
            ValidateOptionsResult result = Validate(WithRanges(setting, ["192.0.2.0/24", entry]));

            Assert.Equal(
                $"Acme:Validation:{setting}: '{entry}' is not a CIDR range, such as '10.0.0.0/8' or 'fc00::/7'.",
                Assert.Single(result.Failures!));
        }
    }

    [Theory]
    [InlineData(null, "dns-01,http-01,tls-alpn-01")]
    [InlineData(new[] { "dns-01" }, "dns-01")]
    [InlineData(new[] { "dns-01", "http-01" }, "dns-01,http-01")]
    [InlineData(new[] { "dns-01", "dns-01" }, "dns-01")]
    [InlineData(new[] { "DNS-01", "Http-01" }, "dns-01,http-01")]
    public void The_offer_missing_is_every_single_use_type_and_a_list_is_the_whole_offer(string[]? configured, string offered)
    {
        Assert.True(Validate(new ValidationOptions { OfferedChallengeTypes = configured }).Succeeded);
        Assert.Equal(offered, string.Join(',', ValidationOptions.ParseChallengeTypes(configured, s_implemented).Order(StringComparer.Ordinal)));
    }

    [Fact]
    public void The_offer_empty_is_refused_because_it_would_offer_nothing()
    {
        ValidateOptionsResult result = Validate(new ValidationOptions { OfferedChallengeTypes = [] });

        Assert.Equal(
            "Acme:Validation:OfferedChallengeTypes: offers no challenge type; remove the setting to offer the default.",
            Assert.Single(result.Failures!));
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("htp-01")]
    public void The_offer_refuses_an_empty_or_unknown_entry_naming_it(string entry)
    {
        ValidateOptionsResult result = Validate(new ValidationOptions { OfferedChallengeTypes = ["dns-01", entry] });

        Assert.Equal(
            $"Acme:Validation:OfferedChallengeTypes: '{entry}' is not a challenge type this ACME Server implements; "
                + "it implements dns-01, dns-persist-01, http-01, tls-alpn-01.",
            Assert.Single(result.Failures!));
    }

    [Theory]
    [InlineData(null, "acme.contoso.test")]
    [InlineData(new[] { "pki.contoso.test" }, "pki.contoso.test")]
    [InlineData(new[] { "pki.contoso.test", "contoso.test" }, "pki.contoso.test,contoso.test")]
    [InlineData(new[] { "pki.contoso.test", "pki.contoso.test" }, "pki.contoso.test")]
    public void The_issuer_domain_names_missing_are_the_base_URL_s_host_and_a_repeated_one_counts_once(string[]? configured, string names)
    {
        ValidationOptions options = new() { OfferedChallengeTypes = ["dns-persist-01"], DnsPersistIssuerDomainNames = configured };

        Assert.True(Validate(options).Succeeded);
        Assert.True(DnsPersistIssuers.TryResolve(configured, "https://acme.contoso.test/", out IReadOnlyList<string> resolved, out _));
        Assert.Equal(names, string.Join(',', resolved));
    }

    [Fact]
    public void The_issuer_domain_names_empty_are_refused_because_one_to_ten_are_required()
    {
        ValidateOptionsResult result = Validate(new ValidationOptions { DnsPersistIssuerDomainNames = [] });

        Assert.Equal(
            "Acme:Validation:DnsPersistIssuerDomainNames lists 0 names; 1 to 10 are required, or remove the setting for the host of the base URL.",
            Assert.Single(result.Failures!));
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("Pki.Contoso.Test")]
    [InlineData("pki.contoso.test.")]
    public void The_issuer_domain_names_refuse_an_empty_entry_and_one_not_in_lowercase(string entry)
    {
        ValidateOptionsResult result = Validate(new ValidationOptions { DnsPersistIssuerDomainNames = ["contoso.test", entry] });

        Assert.Equal(
            $"Acme:Validation:DnsPersistIssuerDomainNames '{entry}' is not a lowercase A-label domain name without a trailing dot.",
            Assert.Single(result.Failures!));
    }

    [Fact]
    public void A_null_entry_from_a_JSON_null_is_refused_in_every_list_rather_than_thrown_on()
    {
        // The binder puts a JSON null into the array as a null entry, whatever the element type says.
        string[] withNull = [null!];
        ValidationOptions options = new()
        {
            RetryDelays = withNull,
            DeniedConnectionTargets = withNull,
            PermittedConnectionTargets = withNull,
            DeniedQueryTargets = withNull,
            PermittedQueryTargets = withNull,
            OfferedChallengeTypes = withNull,
            DnsPersistIssuerDomainNames = withNull,
        };

        ValidateOptionsResult result = Validate(options);

        Assert.Equal(7, result.Failures!.Count());
        Assert.All(result.Failures!, failure => Assert.Contains("''", failure, StringComparison.Ordinal));
    }
}
