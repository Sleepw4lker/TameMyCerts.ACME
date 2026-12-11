namespace TameMyCerts.Acme.Domain.Tests;

/// <summary>How much of a value from the request a problem document echoes back.</summary>
public sealed class ProblemDetailTests
{
    [Fact]
    public void A_value_of_exactly_sixty_four_characters_is_echoed_unchanged()
    {
        string value = new('a', 64);

        Assert.Equal(value, ProblemDetail.Echo(value));
    }

    [Fact]
    public void A_value_of_sixty_five_characters_is_cut_to_sixty_four_and_marked_as_cut()
    {
        string value = new string('a', 64) + "b";

        Assert.Equal(new string('a', 64) + "...", ProblemDetail.Echo(value));
    }

    [Fact]
    public void A_character_outside_the_basic_plane_that_straddles_the_cut_is_left_out_whole()
    {
        // U+1F512 is two UTF-16 code units: the 64th character is its first half.
        string value = new string('a', 63) + "\U0001F512" + "b";

        string echoed = ProblemDetail.Echo(value);

        Assert.Equal(new string('a', 63) + "...", echoed);
        Assert.DoesNotContain(echoed, char.IsSurrogate);
    }
}
