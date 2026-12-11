using System.Globalization;
using System.Text;

namespace TameMyCerts.Acme.Domain;

/// <summary>
/// Text from outside, a client's above all, made safe to write where a person or a line-oriented
/// tool reads it: the Diagnostic Log and the Audit Events. Each sink keeps its own treatment of
/// line breaks; this is what every one of them does besides.
/// </summary>
public static class UntrustedText
{
    /// <summary>
    /// The text with every character that is not shown as itself written as a visible escape:
    /// <c>\u001B</c> for ESC, <c>\u202E</c> for a right-to-left override, <c>\U000E0001</c> for a
    /// format character outside the basic plane. That is every control character (C0, DEL and C1), the
    /// line and paragraph separators, every format character (the bidi embeddings, overrides,
    /// isolates and marks, the zero-width characters, the byte order mark) and half a surrogate
    /// pair standing alone. Such a character could move the cursor, clear or rewrite a line on a
    /// terminal, reorder what a reader sees, or hide text from one. Everything else, letters and
    /// symbols of any script included, is kept; text with nothing to escape is returned as it is.
    /// </summary>
    /// <remarks>
    /// A backslash is not escaped, so text that already reads <c>\u001B</c> is shown as written;
    /// the point is that nothing invisible reaches the reader, not that the escape is reversible.
    /// </remarks>
    public static string Neutralise(string text)
    {
        StringBuilder? escaped = null;

        for (int index = 0; index < text.Length; index++)
        {
            char character = text[index];

            if (char.IsHighSurrogate(character) && index + 1 < text.Length && char.IsLowSurrogate(text[index + 1]))
            {
                Rune pair = new(character, text[index + 1]);

                if (Rune.GetUnicodeCategory(pair) is UnicodeCategory.Format)
                {
                    escaped ??= new StringBuilder(text, 0, index, text.Length + 16);
                    escaped.Append(CultureInfo.InvariantCulture, $"\\U{pair.Value:X8}");
                }
                else
                {
                    escaped?.Append(character).Append(text[index + 1]);
                }

                index++;
            }
            else if (IsHidden(character))
            {
                escaped ??= new StringBuilder(text, 0, index, text.Length + 16);
                escaped.Append(CultureInfo.InvariantCulture, $"\\u{(int)character:X4}");
            }
            else
            {
                escaped?.Append(character);
            }
        }

        return escaped?.ToString() ?? text;
    }

    /// <summary>
    /// The text cut to at most <paramref name="length"/> characters, one fewer when the cut would
    /// fall between the two halves of a surrogate pair, so that no cut leaves half a character.
    /// Text that fits is returned as it is.
    /// </summary>
    public static string Cut(string text, int length) =>
        text.Length <= length
            ? text
            : text[..(char.IsHighSurrogate(text[length - 1]) ? length - 1 : length)];

    private static bool IsHidden(char character) =>
        char.GetUnicodeCategory(character) is UnicodeCategory.Control
            or UnicodeCategory.Format
            or UnicodeCategory.LineSeparator
            or UnicodeCategory.ParagraphSeparator
            or UnicodeCategory.Surrogate;
}
