using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Server.Retention;

namespace TameMyCerts.Acme.Server.Tests.Composition;

public sealed class RetentionOptionsValidatorTests
{
    private static ValidateOptionsResult Validate(TimeSpan dormancy) =>
        new RetentionOptionsValidator().Validate(name: null, new RetentionOptions { AccountDormancy = dormancy });

    [Fact]
    public void Accounts_are_dormant_after_two_years_unless_the_settings_file_says_otherwise()
    {
        Assert.Equal(TimeSpan.FromDays(730), new RetentionOptions().AccountDormancy);
        Assert.True(Validate(new RetentionOptions().AccountDormancy).Succeeded);
    }

    [Fact]
    public void Ninety_days_is_the_shortest_dormancy_period_accepted()
    {
        Assert.True(Validate(TimeSpan.FromDays(90)).Succeeded);
        Assert.False(Validate(TimeSpan.FromDays(90) - TimeSpan.FromTicks(1)).Succeeded);
    }

    [Fact]
    public void A_refusal_names_the_setting()
    {
        ValidateOptionsResult result = Validate(TimeSpan.FromDays(7));

        Assert.Contains("Acme:Retention:AccountDormancy", result.FailureMessage);
        Assert.Equal(
            "Acme:Retention:AccountDormancy (7.00:00:00) must be at least 90.00:00:00 so that a typo cannot delete Accounts "
                + "that are in use: how long an Account that holds nothing may go without signing a request before it is deleted.",
            Assert.Single(result.Failures!));
    }

    [Fact]
    public void A_very_large_value_is_how_a_deployment_asks_for_never()
    {
        Assert.True(Validate(TimeSpan.MaxValue).Succeeded);
    }

    private static ValidateOptionsResult ValidateChainCache(TimeSpan lifetime) =>
        new RetentionOptionsValidator().Validate(name: null, new RetentionOptions { CertificateChainCache = lifetime });

    [Fact]
    public void Chains_are_cached_for_seven_days_unless_the_settings_file_says_otherwise()
    {
        Assert.Equal(TimeSpan.FromDays(7), new RetentionOptions().CertificateChainCache);
        Assert.True(Validate(new RetentionOptions().AccountDormancy).Succeeded);
        Assert.True(ValidateChainCache(new RetentionOptions().CertificateChainCache).Succeeded);
    }

    [Fact]
    public void Seven_to_thirty_days_is_the_range_of_chain_cache_lifetimes_accepted()
    {
        Assert.True(ValidateChainCache(TimeSpan.FromDays(7)).Succeeded);
        Assert.True(ValidateChainCache(TimeSpan.FromDays(30)).Succeeded);
        Assert.False(ValidateChainCache(new TimeSpan(6, 23, 59, 59)).Succeeded);
        Assert.False(ValidateChainCache(new TimeSpan(30, 0, 0, 1)).Succeeded);
    }

    [Fact]
    public void A_refused_chain_cache_lifetime_names_the_setting_the_bounds_and_why()
    {
        string? message = ValidateChainCache(TimeSpan.FromDays(1)).FailureMessage;

        Assert.Contains("Acme:Retention:CertificateChainCache", message);
        Assert.Contains("7.00:00:00", message);
        Assert.Contains("30.00:00:00", message);
        Assert.Contains("Order", message);
        Assert.Contains("database", message);
    }

    [Fact]
    public void An_upper_bound_refusal_names_the_setting_too()
    {
        Assert.Contains("Acme:Retention:CertificateChainCache", ValidateChainCache(TimeSpan.FromDays(31)).FailureMessage);
    }
}
