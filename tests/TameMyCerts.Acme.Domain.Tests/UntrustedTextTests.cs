namespace TameMyCerts.Acme.Domain.Tests;

/// <summary>Text from outside, made safe for a reader: nothing invisible survives, and no cut halves a character.</summary>
public sealed class UntrustedTextTests
{
    private const string Backslash = "\\";

    [Theory]
    [InlineData("\u0000", "u0000")]
    [InlineData("\u001b", "u001B")]
    [InlineData("\u0007", "u0007")]
    [InlineData("\u0009", "u0009")]
    [InlineData("\u000a", "u000A")]
    [InlineData("\u000b", "u000B")]
    [InlineData("\u000c", "u000C")]
    [InlineData("\u000d", "u000D")]
    [InlineData("\u007f", "u007F")]
    [InlineData("\u0085", "u0085")]
    [InlineData("\u009b", "u009B")]
    [InlineData("\u2028", "u2028")]
    [InlineData("\u2029", "u2029")]
    [InlineData("\u200b", "u200B")]
    [InlineData("\u200e", "u200E")]
    [InlineData("\u200f", "u200F")]
    [InlineData("\u202a", "u202A")]
    [InlineData("\u202e", "u202E")]
    [InlineData("\u2066", "u2066")]
    [InlineData("\u2069", "u2069")]
    [InlineData("\u061c", "u061C")]
    [InlineData("\ufeff", "uFEFF")]
    public void A_control_separator_or_format_character_is_written_as_a_visible_escape(string character, string escape)
    {
        Assert.Equal("a" + Backslash + escape + "b", UntrustedText.Neutralise("a" + character + "b"));
    }

    [Fact]
    public void A_format_character_outside_the_basic_plane_is_written_as_one_long_escape()
    {
        // U+E0001 LANGUAGE TAG, a format character, as its surrogate pair.
        Assert.Equal("a" + Backslash + "U000E0001b", UntrustedText.Neutralise("a\U000E0001b"));
        Assert.Equal(Backslash + "u0007" + Backslash + "U000E0001", UntrustedText.Neutralise("\u0007\U000E0001"));
    }

    [Fact]
    public void Half_a_surrogate_pair_standing_alone_is_written_as_a_visible_escape()
    {
        // Built in code: an attribute argument cannot carry half a pair, it arrives as U+FFFD.
        char high = (char)0xD83D;
        char low = (char)0xDD12;

        Assert.Equal("a" + Backslash + "uD83Db", UntrustedText.Neutralise("a" + high + "b"));
        Assert.Equal("a" + Backslash + "uD83D", UntrustedText.Neutralise("a" + high));
        Assert.Equal("a" + Backslash + "uDD12b", UntrustedText.Neutralise("a" + low + "b"));
    }

    [Fact]
    public void Visible_text_in_any_script_is_returned_as_it_is()
    {
        string text = "Zertifikat f\u00fcr b\u00fccher.example \u2013 \u8a3c\u660e\u66f8 \u05e9\u05dc\u05d5\u05dd \U0001F512 %n {0} \\u001B";

        Assert.Same(text, UntrustedText.Neutralise(text));
    }

    [Fact]
    public void Text_after_the_first_escape_is_kept_as_it_was_a_surrogate_pair_included()
    {
        Assert.Equal("x" + Backslash + "u001By\U0001F512z", UntrustedText.Neutralise("x\u001by\U0001F512z"));
    }

    [Fact]
    public void Text_that_fits_is_not_cut()
    {
        Assert.Equal("abc", UntrustedText.Cut("abc", 3));
    }

    [Fact]
    public void Text_longer_than_the_length_is_cut_to_it()
    {
        Assert.Equal("ab", UntrustedText.Cut("abc", 2));
    }

    [Fact]
    public void A_cut_that_would_fall_inside_a_surrogate_pair_leaves_the_whole_pair_out()
    {
        Assert.Equal("ab", UntrustedText.Cut("ab\U0001F512c", 3));
        Assert.Equal("ab\U0001F512", UntrustedText.Cut("ab\U0001F512c", 4));
    }

    [Fact]
    public void Text_that_fits_is_returned_as_it_is_even_when_it_ends_in_half_a_surrogate_pair()
    {
        Assert.Equal("ab\uD83D", UntrustedText.Cut("ab\uD83D", 3));
    }
}
