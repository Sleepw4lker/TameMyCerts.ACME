namespace TameMyCerts.Acme.Domain.Tests;

/// <summary>
/// Base64url as RFC 7515 §2 writes it (RFC 8555 §6.1): the padded and spaced spellings the
/// platform's own validator lets through are refused, like anything else that is not it.
/// </summary>
public sealed class StrictBase64UrlTests
{
    [Theory]
    [InlineData("", "")]
    [InlineData("e30", "7B7D")]
    [InlineData("AA", "00")]
    [InlineData("AAAA", "000000")]
    [InlineData("-_8", "FBFF")]
    public void Base64url_as_RFC_7515_writes_it_decodes(string text, string expected)
    {
        Assert.True(StrictBase64Url.IsValid(text));
        Assert.True(StrictBase64Url.TryDecode(text, out byte[]? bytes));
        Assert.Equal(expected, Convert.ToHexString(bytes));
    }

    [Theory]
    [InlineData("e30=")]
    [InlineData("AA==")]
    [InlineData("AA=")]
    [InlineData("=")]
    [InlineData(" e30")]
    [InlineData("e30 ")]
    [InlineData("e 30")]
    [InlineData("e30\n")]
    [InlineData("e3\r\n0")]
    [InlineData("\te30")]
    [InlineData("AA%%")]
    [InlineData("+/8")]
    [InlineData("A")]
    [InlineData("AB")]
    [InlineData("e30é")]
    public void Padding_white_space_and_anything_outside_the_alphabet_or_canonical_form_is_refused(string text)
    {
        Assert.False(StrictBase64Url.IsValid(text));
        Assert.False(StrictBase64Url.TryDecode(text, out byte[]? bytes));
        Assert.Null(bytes);
    }
}
