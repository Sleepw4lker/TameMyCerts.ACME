using System.Buffers.Binary;
using TameMyCerts.Acme.DirectoryServices.Discovery;

namespace TameMyCerts.Acme.DirectoryServices.Tests.Discovery;

/// <summary>The <c>PKI_PERIOD</c> encoding Active Directory keeps Certificate Template durations in.</summary>
public sealed class PkiPeriodTests
{
    [Fact]
    public void Reads_six_weeks_from_the_bytes_the_certificate_templates_console_writes()
    {
        // -36288000000000 hundred-nanosecond intervals, little-endian: what a template with the
        // console's default renewal period of six weeks carries.
        byte[] value = [0x00, 0x80, 0xA6, 0x0A, 0xFF, 0xDE, 0xFF, 0xFF];

        Assert.True(PkiPeriod.TryDecode(value, out TimeSpan period));
        Assert.Equal(TimeSpan.FromDays(42), period);
    }

    [Fact]
    public void Reads_zero()
    {
        Assert.True(PkiPeriod.TryDecode(new byte[8], out TimeSpan period));
        Assert.Equal(TimeSpan.Zero, period);
    }

    [Theory]
    [InlineData(null)]
    [InlineData(new byte[0])]
    [InlineData(new byte[] { 0x00, 0x00, 0x1F, 0x04, 0x33, 0xDF, 0xFF })]
    [InlineData(new byte[] { 0x00, 0x00, 0x1F, 0x04, 0x33, 0xDF, 0xFF, 0xFF, 0x00 })]
    public void Refuses_anything_but_eight_bytes(byte[]? value)
    {
        Assert.False(PkiPeriod.TryDecode(value, out TimeSpan period));
        Assert.Equal(TimeSpan.Zero, period);
    }

    [Fact]
    public void Reads_a_thousand_years_the_longest_period_it_takes_as_usable_and_refuses_a_tick_more()
    {
        byte[] longest = new byte[8];
        byte[] longer = new byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(longest, -TimeSpan.FromDays(365_250).Ticks);
        BinaryPrimitives.WriteInt64LittleEndian(longer, -TimeSpan.FromDays(365_250).Ticks - 1);

        Assert.True(PkiPeriod.TryDecode(longest, out TimeSpan period));
        Assert.Equal(PkiPeriod.Longest, period);
        Assert.False(PkiPeriod.TryDecode(longer, out _));
    }

    [Fact]
    public void Refuses_a_positive_value_since_the_encoding_stores_durations_negated()
    {
        byte[] value = [0x00, 0x80, 0xC6, 0xA4, 0x7E, 0x8D, 0x03, 0x00];

        Assert.False(PkiPeriod.TryDecode(value, out TimeSpan period));
        Assert.Equal(TimeSpan.Zero, period);
    }

    [Fact]
    public void Refuses_the_most_negative_value_whose_negation_is_no_duration()
    {
        // long.MinValue has no positive counterpart: negated it stays negative, and a negative
        // Renewal Period or validity period is no duration a template can state.
        byte[] value = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80];

        Assert.False(PkiPeriod.TryDecode(value, out TimeSpan period));
        Assert.Equal(TimeSpan.Zero, period);
    }

    [Theory]
    [InlineData(new byte[] { 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80 })] // -long.MaxValue: about 29,227 years
    [InlineData(new byte[] { 0x00, 0x00, 0x54, 0x2C, 0x82, 0x29, 0x3C, 0xD4 })] // ten thousand years of 365 days
    public void Refuses_a_period_longer_than_any_date_can_be_moved_by(byte[] value)
    {
        // DateTime ends in 9999: a period this long cannot be added to or taken from an issuance
        // date or a notAfter, and the Renewal Window and the readiness report both do exactly that.
        Assert.False(PkiPeriod.TryDecode(value, out TimeSpan period));
        Assert.Equal(TimeSpan.Zero, period);
    }
}
