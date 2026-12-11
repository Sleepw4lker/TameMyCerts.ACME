using TameMyCerts.Acme.Server.Orders;

namespace TameMyCerts.Acme.Server.Tests.Orders;

/// <summary>
/// The answers the newOrder limit gives: an exempt Order and a counted one are both placed at once,
/// and only the exempt one skips the duplicate certificate limit afterwards.
/// </summary>
public sealed class NewOrderAllowanceResultTests
{
    [Fact]
    public void An_exempt_Order_is_placed_at_once_and_marked_exempt()
    {
        NewOrderAllowanceResult exempt = NewOrderAllowanceResult.Exempt;

        Assert.True(exempt.IsAllowed);
        Assert.True(exempt.IsExempt);
        Assert.Equal(TimeSpan.Zero, exempt.RetryAfter);
        Assert.Null(exempt.Problem);
    }

    [Fact]
    public void An_allowed_Order_is_placed_at_once_and_counted()
    {
        NewOrderAllowanceResult allowed = NewOrderAllowanceResult.Allowed;

        Assert.True(allowed.IsAllowed);
        Assert.False(allowed.IsExempt);
        Assert.Equal(TimeSpan.Zero, allowed.RetryAfter);
        Assert.Null(allowed.Problem);
    }
}
