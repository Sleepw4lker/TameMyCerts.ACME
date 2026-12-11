using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Protocol;

namespace TameMyCerts.Acme.Server.Tests.Protocol;

/// <summary>The cursor of the orders list (ADR 0089): opaque to the client, short, and strict on the way back in.</summary>
public sealed class OrdersCursorTests
{
    [Fact]
    public void A_position_survives_the_round_trip_and_the_cursor_is_short()
    {
        OrdersPosition position = new(new DateTime(2026, 3, 1, 12, 0, 0, 123, DateTimeKind.Utc).AddTicks(4567), "AbCdEfGhIjKlMnOpQrStUvWxYz012345");

        string cursor = OrdersCursor.Encode(position);

        Assert.True(OrdersCursor.TryDecode(cursor, out OrdersPosition decoded));
        Assert.Equal(position, decoded);
        Assert.Equal(DateTimeKind.Utc, decoded.CreatedAtUtc.Kind);
        Assert.InRange(cursor.Length, 1, 100);
    }

    [Fact]
    public void The_cursor_the_refusals_below_respell_is_one()
    {
        Assert.True(OrdersCursor.TryDecode("MTIzLmE", out OrdersPosition position));

        Assert.Equal(new OrdersPosition(new DateTime(123, DateTimeKind.Utc), "a"), position);
    }

    [Fact]
    public void A_cursor_at_the_last_tick_a_date_has_is_one_and_a_tick_later_is_not()
    {
        Assert.True(OrdersCursor.TryDecode("MzE1NTM3ODk3NTk5OTk5OTk5OS5h", out OrdersPosition position));
        Assert.Equal(new OrdersPosition(DateTime.SpecifyKind(DateTime.MaxValue, DateTimeKind.Utc), "a"), position);
        Assert.False(OrdersCursor.TryDecode("MzE1NTM3ODk3NjAwMDAwMDAwMC5h", out _));
    }

    [Theory]
    [InlineData("")]
    [InlineData("!!")]
    [InlineData("MTIz")]
    [InlineData("LnJlc3Q")]
    [InlineData("MTIzLg")]
    [InlineData("YWJjLnJlc3Q")]
    [InlineData("LTEuYQ")]
    [InlineData("OTk5OTk5OTk5OTk5OTk5OTk5OTkuYQ")]
    [InlineData("MTIzLmE=")]
    [InlineData("MTIz LmE")]
    [InlineData("MTIzLmE\n")]
    public void Anything_but_a_cursor_is_refused(string cursor) =>
        Assert.False(OrdersCursor.TryDecode(cursor, out _));
}
