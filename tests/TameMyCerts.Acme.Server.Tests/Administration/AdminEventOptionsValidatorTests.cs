using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Server.Administration;

namespace TameMyCerts.Acme.Server.Tests.Administration;

/// <summary>
/// The client failure threshold is the first failure by default and is held to one to ten, so that
/// a start or a reload with anything else is refused, naming the setting and what it is for (ADR 0125).
/// </summary>
public sealed class AdminEventOptionsValidatorTests
{
    private static ValidateOptionsResult Validate(int failuresInARow) =>
        new AdminEventOptionsValidator().Validate(null, new AdminEventOptions { ClientFailuresInARow = failuresInARow });

    [Fact]
    public void The_default_is_the_first_failure_and_is_accepted()
    {
        AdminEventOptions options = new();

        Assert.Equal(AdminEventOptions.DefaultClientFailuresInARow, options.ClientFailuresInARow);
        Assert.Equal(1, AdminEventOptions.DefaultClientFailuresInARow);
        Assert.True(new AdminEventOptionsValidator().Validate(null, options).Succeeded);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(3)]
    [InlineData(10)]
    public void A_threshold_from_one_to_ten_is_accepted(int failuresInARow)
    {
        Assert.True(Validate(failuresInARow).Succeeded);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(11)]
    [InlineData(-1)]
    public void A_threshold_outside_one_to_ten_is_refused_with_what_it_is_for(int failuresInARow)
    {
        ValidateOptionsResult result = Validate(failuresInARow);

        Assert.True(result.Failed);
        Assert.Equal(
            $"Acme:AdminEvents:ClientFailuresInARow ({failuresInARow}) must be between 1 and 10: how many terminal failures in a row "
                + "of the same Account and Identifier, or Certificate Template, are a client that keeps failing.",
            Assert.Single(result.Failures!));
    }
}
