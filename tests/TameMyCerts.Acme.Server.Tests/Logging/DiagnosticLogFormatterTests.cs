using Serilog.Events;
using Serilog.Parsing;
using TameMyCerts.Acme.Server.Logging;

namespace TameMyCerts.Acme.Server.Tests.Logging;

/// <summary>One entry per line, fixed field order, UTC timestamps, continuations indented.</summary>
public sealed class DiagnosticLogFormatterTests
{
    private static readonly DateTimeOffset s_at = new(2026, 3, 1, 13, 0, 5, 123, TimeSpan.FromHours(1));

    private static string Format(
        string message,
        LogEventLevel level = LogEventLevel.Information,
        Exception? exception = null,
        params (string Name, object? Value)[] properties)
    {
        LogEvent logEvent = new(
            s_at,
            level,
            exception,
            new MessageTemplateParser().Parse(message),
            properties.Select(property => new LogEventProperty(property.Name, new ScalarValue(property.Value))));
        using StringWriter output = new();

        new DiagnosticLogFormatter().Format(logEvent, output);

        return output.ToString();
    }

    [Fact]
    public void Writes_timestamp_level_correlation_category_and_message_in_that_order_with_the_timestamp_in_UTC()
    {
        string line = Format(
            "Issued certificate {SerialNumber}.",
            properties: [("CorrelationId", "0HN1:00000001"), ("SourceContext", "TameMyCerts.Acme.Server.Issuance.OrderFinalization"), ("SerialNumber", "01AB")]);

        Assert.Equal(
            "2026-03-01T12:00:05.123Z INF 0HN1:00000001 TameMyCerts.Acme.Server.Issuance.OrderFinalization Issued certificate \"01AB\"." + Environment.NewLine,
            line);
    }

    [Fact]
    public void A_line_outside_any_request_or_work_item_shows_placeholders_so_that_no_column_is_empty()
    {
        Assert.Equal("2026-03-01T12:00:05.123Z WRN - - Starting." + Environment.NewLine, Format("Starting.", LogEventLevel.Warning));
    }

    [Fact]
    public void A_property_that_is_not_a_scalar_counts_as_absent()
    {
        LogEvent logEvent = new(
            s_at,
            LogEventLevel.Information,
            null,
            new MessageTemplateParser().Parse("x"),
            [new LogEventProperty("CorrelationId", new SequenceValue([])), new LogEventProperty("SourceContext", new ScalarValue(null))]);
        using StringWriter output = new();

        new DiagnosticLogFormatter().Format(logEvent, output);

        Assert.Equal("2026-03-01T12:00:05.123Z INF - - x" + Environment.NewLine, output.ToString());
    }

    [Theory]
    [InlineData(LogEventLevel.Verbose, "VRB")]
    [InlineData(LogEventLevel.Debug, "DBG")]
    [InlineData(LogEventLevel.Information, "INF")]
    [InlineData(LogEventLevel.Warning, "WRN")]
    [InlineData(LogEventLevel.Error, "ERR")]
    [InlineData(LogEventLevel.Fatal, "FTL")]
    public void Levels_are_three_letters(LogEventLevel level, string abbreviation)
    {
        Assert.Equal("2026-03-01T12:00:05.123Z " + abbreviation + " - - x" + Environment.NewLine, Format("x", level));
    }

    [Fact]
    public void Multi_line_content_is_indented_so_that_line_oriented_tools_tell_a_continuation_from_an_entry()
    {
        string line = Format("first\nsecond\r\nthird", LogEventLevel.Error, new InvalidOperationException("broken"));
        string[] lines = line.Split(Environment.NewLine);

        Assert.Equal("2026-03-01T12:00:05.123Z ERR - - first", lines[0]);
        Assert.Equal("    second", lines[1]);
        Assert.Equal("    third", lines[2]);
        Assert.StartsWith("    System.InvalidOperationException: broken", lines[3]);
        Assert.Equal(string.Empty, lines[^1]);
        Assert.All(lines.Skip(1).SkipLast(1), continuation => Assert.StartsWith("    ", continuation));
    }

    [Theory]
    [InlineData("\r")]
    [InlineData("\n")]
    [InlineData("\r\n")]
    [InlineData("\u0085")]
    [InlineData("\u2028")]
    [InlineData("\u2029")]
    public void Every_line_terminator_counts_as_one_line_break_and_is_indented(string terminator)
    {
        Assert.Equal(
            "2026-03-01T12:00:05.123Z INF - - first" + Environment.NewLine + "    second" + Environment.NewLine + "    third" + Environment.NewLine,
            Format("first" + terminator + "second" + terminator + "third"));
    }

    [Fact]
    public void A_bare_carriage_return_in_client_text_cannot_forge_an_entry_of_its_own()
    {
        string line = Format(
            "Refused: {Detail}",
            properties: [("Detail", "x\r2026-11-17T03:00:00.000Z ERR - Audit trail cleared")]);
        string[] lines = line.Split(Environment.NewLine);

        Assert.Equal(["2026-03-01T12:00:05.123Z INF - - Refused: \"x", "    2026-11-17T03:00:00.000Z ERR - Audit trail cleared\"", string.Empty], lines);
        Assert.DoesNotContain('\r', line.Replace(Environment.NewLine, string.Empty, StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("\u001b", "\\u001B")]
    [InlineData("\u0007", "\\u0007")]
    [InlineData("\u000b", "\\u000B")]
    [InlineData("\u000c", "\\u000C")]
    [InlineData("\u007f", "\\u007F")]
    [InlineData("\u0009", "\\u0009")]
    [InlineData("\u009b", "\\u009B")]
    [InlineData("\u202e", "\\u202E")]
    [InlineData("\u2066", "\\u2066")]
    [InlineData("\u200e", "\\u200E")]
    [InlineData("\u200b", "\\u200B")]
    public void A_control_bidi_or_invisible_character_in_client_text_is_written_as_a_visible_escape(string character, string escape)
    {
        Assert.Equal("2026-03-01T12:00:05.123Z INF - - before" + escape + "after" + Environment.NewLine, Format("before" + character + "after"));
    }

    [Theory]
    [InlineData("\u001b")]
    [InlineData("\u0007")]
    [InlineData("\u000b")]
    [InlineData("\u000c")]
    [InlineData("\u007f")]
    [InlineData("\u0085")]
    [InlineData("\u2028")]
    [InlineData("\u2029")]
    [InlineData("\u202e")]
    [InlineData("\u200b")]
    public void No_control_line_separator_or_bidi_character_from_client_text_reaches_the_line(string character)
    {
        string line = Format("Refused: {Detail}", properties: [("Detail", "x" + character + "[2K forged" + character + "y")]);

        Assert.DoesNotContain(line.Replace(Environment.NewLine, string.Empty, StringComparison.Ordinal), IsHidden);
    }

    [Fact]
    public void The_correlation_identifier_and_category_are_neutralised_as_well()
    {
        string line = Format("x", properties: [("CorrelationId", "a\u001bb"), ("SourceContext", "c\u202ed")]);

        Assert.Equal("2026-03-01T12:00:05.123Z INF a\\u001Bb c\\u202Ed x" + Environment.NewLine, line);
    }

    [Fact]
    public void Ordinary_text_in_any_script_is_written_as_it_is()
    {
        const string text = "Zertifikat f\u00fcr www.b\u00fccher.example \u2013 \u8a3c\u660e\u66f8 \U0001F512";

        Assert.Equal("2026-03-01T12:00:05.123Z INF - - " + text + Environment.NewLine, Format(text));
    }

    [Fact]
    public void For_any_text_the_only_control_characters_in_the_output_are_the_line_breaks_it_writes_itself()
    {
        // Property-based with a fixed seed, so that a failure reproduces: strings drawn from the
        // whole of UTF-16, weighted towards C0, C1, the separators and the bidi controls.
        Random random = new(1100);
        char[] alphabet = [.. Enumerable.Range(0, 0x40).Select(code => (char)code), (char)0x7F, .. Enumerable.Range(0x80, 0x20).Select(code => (char)code),
            '\u2028', '\u2029', '\u200b', '\u200e', '\u200f', '\u202a', '\u202e', '\u2066', '\u2069', '\ufeff', '\ud83d', '\udd12', 'a', ' '];

        for (int sample = 0; sample < 2000; sample++)
        {
            char[] text = new char[random.Next(0, 64)];

            for (int index = 0; index < text.Length; index++)
            {
                text[index] = random.Next(4) is 0 ? (char)random.Next(0, 0x10000) : alphabet[random.Next(alphabet.Length)];
            }

            string line = Format("{Text}", properties: [("Text", new string(text))]);
            string withoutOwnBreaks = line.Replace(Environment.NewLine, string.Empty, StringComparison.Ordinal);

            Assert.DoesNotContain(withoutOwnBreaks, IsHidden);
        }
    }

    /// <summary>A character that must never reach a line: a control character, a line or paragraph separator, or an invisible format character.</summary>
    private static bool IsHidden(char character) =>
        char.GetUnicodeCategory(character) is System.Globalization.UnicodeCategory.Control
            or System.Globalization.UnicodeCategory.LineSeparator
            or System.Globalization.UnicodeCategory.ParagraphSeparator
            or System.Globalization.UnicodeCategory.Format;
}
