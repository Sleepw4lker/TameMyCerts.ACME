using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Server.Capacity;

namespace TameMyCerts.Acme.Server.Tests.Capacity;

/// <summary>A limit the ACME Server cannot measure against fails the host at startup, where an administrator is watching.</summary>
public sealed class DatabaseCapacityOptionsValidatorTests
{
    private static ValidateOptionsResult Validate(DatabaseCapacityOptions options) =>
        new DatabaseCapacityOptionsValidator().Validate(null, options);

    [Fact]
    public void The_defaults_are_ninety_percent_of_the_Express_editions_cap_and_a_warning_at_eighty_percent()
    {
        DatabaseCapacityOptions options = new();

        Assert.Equal(9_663_676_416, options.SizeLimitBytes);
        Assert.Equal(10L * 1024 * 1024 * 1024 * 9 / 10, options.SizeLimitBytes);
        Assert.Equal(0.8, options.WarningFraction);
        Assert.True(Validate(options).Succeeded);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void A_limit_that_is_not_positive_is_refused(long sizeLimitBytes)
    {
        ValidateOptionsResult result = Validate(new DatabaseCapacityOptions { SizeLimitBytes = sizeLimitBytes });

        Assert.True(result.Failed);
        string failure = Assert.Single(result.Failures);
        Assert.Contains("Acme:Database:SizeLimitBytes", failure);
        Assert.Contains("at most 90% of the database engine's cap", failure);
        Assert.Contains("The default is 9663676416", failure);
        Assert.EndsWith("The default is 9663676416, 90% of the Express edition's cap of 10737418240.", failure);
    }

    [Theory]
    [InlineData(0.0)]
    [InlineData(-0.5)]
    [InlineData(1.01)]
    [InlineData(double.NaN)]
    public void A_warning_fraction_outside_zero_to_one_is_refused(double warningFraction)
    {
        ValidateOptionsResult result = Validate(new DatabaseCapacityOptions { WarningFraction = warningFraction });

        Assert.True(result.Failed);
        Assert.Contains("Acme:Database:WarningFraction", Assert.Single(result.Failures));
    }

    [Fact]
    public void A_refused_warning_fraction_says_what_the_fraction_is_for()
    {
        ValidateOptionsResult result = Validate(new DatabaseCapacityOptions { WarningFraction = 2 });

        Assert.Equal(
            "Acme:Database:WarningFraction (2) must be above 0 and at most 1: the fraction of the limit past which "
                + "an administrator is warned.",
            Assert.Single(result.Failures!));
    }

    [Fact]
    public void A_warning_at_the_limit_itself_is_allowed_and_every_failure_is_reported_together()
    {
        Assert.True(Validate(new DatabaseCapacityOptions { WarningFraction = 1 }).Succeeded);
        Assert.Equal(2, Validate(new DatabaseCapacityOptions { SizeLimitBytes = 0, WarningFraction = 2 }).Failures!.Count());
    }
}
