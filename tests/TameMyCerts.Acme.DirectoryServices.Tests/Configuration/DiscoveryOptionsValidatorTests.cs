using Microsoft.Extensions.Options;
using TameMyCerts.Acme.DirectoryServices.Configuration;

namespace TameMyCerts.Acme.DirectoryServices.Tests.Configuration;

/// <summary>
/// Discovery configuration that cannot mean what an administrator intended is refused at startup,
/// where they are watching.
/// </summary>
public sealed class DiscoveryOptionsValidatorTests
{
    private static ValidateOptionsResult Validate(DiscoveryOptions options) =>
        new DiscoveryOptionsValidator().Validate(name: null, options);

    [Fact]
    public void Accepts_the_defaults()
    {
        Assert.True(Validate(new DiscoveryOptions()).Succeeded);
    }

    [Theory]
    [InlineData(0, "00:00:00")]
    [InlineData(-1, "-00:00:01")]
    public void Refuses_a_refresh_interval_that_is_not_positive_and_says_which_value_it_refused(int seconds, string shown)
    {
        ValidateOptionsResult result = Validate(new DiscoveryOptions { RefreshInterval = TimeSpan.FromSeconds(seconds) });

        Assert.Equal($"Acme:Discovery:RefreshInterval must be positive; '{shown}' is not.", Assert.Single(result.Failures!));
    }
}
