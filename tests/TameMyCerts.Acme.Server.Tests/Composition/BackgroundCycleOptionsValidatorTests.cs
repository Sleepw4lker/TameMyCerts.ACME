using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Server.Composition;

namespace TameMyCerts.Acme.Server.Tests.Composition;

/// <summary>An interval the timer would refuse fails at startup, by name, instead of inside the hosted service.</summary>
public sealed class BackgroundCycleOptionsValidatorTests
{
    private static ValidateOptionsResult Validate(TimeSpan interval) =>
        new BackgroundCycleOptionsValidator().Validate(null, new BackgroundCycleOptions { Interval = interval });

    [Fact]
    public void The_default_interval_is_accepted()
    {
        Assert.True(new BackgroundCycleOptionsValidator().Validate(null, new BackgroundCycleOptions()).Succeeded);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(30_000)]
    [InlineData(4_294_967_294)]
    public void An_interval_the_timer_accepts_is_accepted(double milliseconds)
    {
        Assert.True(Validate(TimeSpan.FromMilliseconds(milliseconds)).Succeeded);
    }

    [Fact]
    public void An_interval_the_timer_accepts_really_is_accepted_by_the_timer()
    {
        using PeriodicTimer shortest = new(BackgroundCycleOptionsValidator.MinimumInterval);
        using PeriodicTimer longest = new(BackgroundCycleOptionsValidator.MaximumInterval);

        Assert.NotNull(shortest);
        Assert.NotNull(longest);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-30_000)]
    public void An_interval_that_is_not_positive_is_refused(double milliseconds)
    {
        ValidateOptionsResult result = Validate(TimeSpan.FromMilliseconds(milliseconds));

        Assert.True(result.Failed);
        Assert.Contains("Acme:BackgroundCycle:Interval", Assert.Single(result.Failures));
        Assert.EndsWith(
            ": how often the hosted service runs one cycle, which is the longest and the shortest the timer behind it can wait.",
            Assert.Single(result.Failures));
    }
}
