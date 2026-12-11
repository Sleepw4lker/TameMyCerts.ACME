using System.Globalization;
using Microsoft.AspNetCore.Http;
using TameMyCerts.Acme.Server.Protocol;

namespace TameMyCerts.Acme.Server.Tests.Protocol;

/// <summary>
/// The one rule every <c>Retry-After</c> follows: whole seconds, rounded up, at least one, and no
/// more than a cap where one applies (ADR 0038).
/// </summary>
public sealed class RetryAfterHeaderTests
{
    [Theory]
    [InlineData(0, 1)]
    [InlineData(-5_000, 1)]
    [InlineData(1, 1)]
    [InlineData(500, 1)]
    [InlineData(1_000, 1)]
    [InlineData(1_001, 2)]
    [InlineData(1_500, 2)]
    [InlineData(59_999, 60)]
    [InlineData(60_000, 60)]
    public void A_wait_is_rounded_up_to_whole_seconds_and_is_at_least_one(int milliseconds, int seconds)
    {
        DefaultHttpContext context = new();

        int written = RetryAfterHeader.Set(context.Response, TimeSpan.FromMilliseconds(milliseconds));

        Assert.Equal(seconds, RetryAfterHeader.Seconds(TimeSpan.FromMilliseconds(milliseconds)));
        Assert.Equal(seconds, written);
        Assert.Equal(seconds.ToString(CultureInfo.InvariantCulture), context.Response.Headers.RetryAfter.ToString());
    }

    [Fact]
    public void A_wait_beyond_what_an_int_holds_saturates_rather_than_overflowing()
    {
        // A duplicate certificate window reaching past the calendar ends at DateTime.MaxValue:
        // thousands of years, far more seconds than Retry-After's int can carry.
        DefaultHttpContext context = new();
        TimeSpan untilTheEndOfTime = DateTime.MaxValue - new DateTime(2026, 11, 30, 0, 0, 0, DateTimeKind.Utc);

        int written = RetryAfterHeader.Set(context.Response, untilTheEndOfTime);

        Assert.Equal(int.MaxValue, RetryAfterHeader.Seconds(TimeSpan.MaxValue));
        Assert.Equal(int.MaxValue, written);
        Assert.Equal("2147483647", context.Response.Headers.RetryAfter.ToString());
        Assert.Equal(600, RetryAfterHeader.Seconds(TimeSpan.MaxValue, TimeSpan.FromMinutes(10)));
        Assert.Equal(int.MaxValue, RetryAfterHeader.Seconds(TimeSpan.MaxValue, TimeSpan.MaxValue));
        Assert.Equal(1, RetryAfterHeader.Seconds(TimeSpan.MinValue));
    }

    [Theory]
    [InlineData(0, 600_000, 1)]
    [InlineData(500, 600_000, 1)]
    [InlineData(1_500, 600_000, 2)]
    [InlineData(599_100, 600_900, 600)]
    [InlineData(600_001, 600_000, 600)]
    [InlineData(700_000, 600_900, 600)]
    [InlineData(5_000, 1_000, 1)]
    public void A_capped_wait_is_rounded_up_but_never_beyond_the_whole_seconds_of_the_cap(int milliseconds, int maximumMilliseconds, int seconds)
    {
        DefaultHttpContext context = new();

        int written = RetryAfterHeader.Set(
            context.Response,
            TimeSpan.FromMilliseconds(milliseconds),
            TimeSpan.FromMilliseconds(maximumMilliseconds));

        Assert.Equal(seconds, written);
        Assert.Equal(seconds.ToString(CultureInfo.InvariantCulture), context.Response.Headers.RetryAfter.ToString());
    }
}
