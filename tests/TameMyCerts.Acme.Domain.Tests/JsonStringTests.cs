using System.Text.Json;

namespace TameMyCerts.Acme.Domain.Tests;

/// <summary>
/// A request member kept as a JSON element reads as a string only when it is one the ACME Server
/// can read: a string with an unpaired surrogate escape parses, but is no value.
/// </summary>
public sealed class JsonStringTests
{
    [Theory]
    [InlineData("\"deactivated\"", "deactivated")]
    [InlineData("\"\"", "")]
    [InlineData("\"\\uD83D\\uDE00\"", "\U0001F600")]
    public void A_readable_JSON_string_reads_as_its_value(string json, string expected)
    {
        using var document = JsonDocument.Parse(json);

        Assert.True(JsonString.TryRead(document.RootElement, out string? value));
        Assert.Equal(expected, value);
    }

    [Theory]
    [InlineData("\"\\uD800\"")]
    [InlineData("\"\\uDC00deactivated\"")]
    [InlineData("\"deactivated\\uD800\"")]
    [InlineData("null")]
    [InlineData("1")]
    [InlineData("[\"deactivated\"]")]
    [InlineData("{}")]
    public void A_member_that_is_not_a_readable_string_reads_as_none(string json)
    {
        using var document = JsonDocument.Parse(json);

        Assert.False(JsonString.TryRead(document.RootElement, out string? value));
        Assert.Null(value);
    }
}
