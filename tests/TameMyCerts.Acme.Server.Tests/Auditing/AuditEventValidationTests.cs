using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Server.Auditing;

namespace TameMyCerts.Acme.Server.Tests.Auditing;

/// <summary>Every write is validated before it is attempted, so that what lands survives a delimited export.</summary>
public sealed class AuditEventValidationTests
{
    /// <summary>Characters an event may carry in all, each field's terminating null included.</summary>
    private const int BudgetCharacters = AuditEventValidation.MaximumPayloadBytes / sizeof(char);

    private static AuditEvent Event(int id, string value) =>
        new(id, "Test", AuditEventSeverity.Informational, [new AuditField("Value", value)]);

    private static AuditEvent Event(params string[] values) =>
        new(1, "Test", AuditEventSeverity.Informational, [.. values.Select((value, index) => new AuditField("F" + index, value))]);

    private static string[] Values(AuditEvent auditEvent) => [.. auditEvent.Fields.Select(field => field.Value)];

    private static int PayloadBytes(AuditEvent auditEvent) => auditEvent.Fields.Sum(field => (field.Value.Length + 1) * sizeof(char));

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(0x10000)]
    public void An_identifier_outside_sixteen_bits_is_refused_because_consumers_would_show_different_numbers(int id)
    {
        ArgumentOutOfRangeException refused = Assert.Throws<ArgumentOutOfRangeException>(() => AuditEventValidation.Normalize(Event(id, "x")));

        Assert.StartsWith("An Audit Event identifier must be between 1 and 65535 to appear identically in every consumer.", refused.Message);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(0xFFFF)]
    public void An_identifier_within_sixteen_bits_passes(int id)
    {
        Assert.Equal(id, AuditEventValidation.Normalize(Event(id, "x")).Id);
    }

    [Fact]
    public void Tabs_commas_line_breaks_and_nulls_are_taken_out_of_every_field()
    {
        AuditEvent normalized = AuditEventValidation.Normalize(Event(1, "a,b\tc\r\nd\re\nf\0g"));

        Assert.Equal("a;b c d e fg", normalized.Field("Value"));
        Assert.Equal("Test", normalized.Name);
    }

    [Fact]
    public void A_percent_sign_is_left_alone_because_field_values_are_substituted_and_never_re_parsed()
    {
        Assert.Equal("fe80::1%12 at 80.0%", AuditEventValidation.NormalizeValue("fe80::1%12 at 80.0%"));
    }

    [Theory]
    [InlineData("\u001b", "\\u001B")]
    [InlineData("\u0007", "\\u0007")]
    [InlineData("\u000b", "\\u000B")]
    [InlineData("\u000c", "\\u000C")]
    [InlineData("\u007f", "\\u007F")]
    [InlineData("\u0085", "\\u0085")]
    [InlineData("\u2028", "\\u2028")]
    [InlineData("\u2029", "\\u2029")]
    [InlineData("\u202e", "\\u202E")]
    [InlineData("\u200b", "\\u200B")]
    public void A_control_separator_bidi_or_invisible_character_is_written_as_a_visible_escape(string character, string escape)
    {
        Assert.Equal("curl/8.0" + escape + "[2K", AuditEventValidation.NormalizeValue("curl/8.0" + character + "[2K"));
    }

    [Fact]
    public void A_field_value_is_never_cut_on_its_own_because_its_length_is_the_events_concern()
    {
        string longValue = new('x', 40000);

        Assert.Equal(longValue, AuditEventValidation.NormalizeValue(longValue));
    }

    [Fact]
    public void An_event_under_the_budget_is_kept_whole_even_with_a_field_far_longer_than_the_old_per_field_clamp()
    {
        string[] values = [new string('a', 10000), "short", new string('b', 3000)];

        Assert.Equal(values, Values(AuditEventValidation.Normalize(Event(values))));
    }

    [Fact]
    public void An_event_exactly_at_the_budget_is_kept_whole()
    {
        // Two fields and their two terminating nulls fill the budget to the last byte.
        string[] values = [new string('a', BudgetCharacters - 2 - 100), new string('b', 100)];

        AuditEvent normalized = AuditEventValidation.Normalize(Event(values));

        Assert.Equal(values, Values(normalized));
        Assert.Equal(AuditEventValidation.MaximumPayloadBytes, PayloadBytes(normalized));
    }

    [Fact]
    public void A_field_exactly_at_the_cut_level_is_kept_whole()
    {
        // Two fields with their two terminating nulls, one character over the budget: the level is
        // the shorter field's length, so it is kept whole and only the longer one is cut to it.
        int level = (BudgetCharacters - 2) / 2;
        string[] values = [new string('a', level), new string('b', level + 1)];

        AuditEvent normalized = AuditEventValidation.Normalize(Event(values));

        Assert.Equal(values[0], normalized.Fields[0].Value);
        Assert.Equal(level, normalized.Fields[1].Value.Length);
        Assert.EndsWith(AuditEventValidation.TruncationMarker, normalized.Fields[1].Value);
        Assert.True(PayloadBytes(normalized) <= AuditEventValidation.MaximumPayloadBytes);
    }

    [Fact]
    public void One_character_over_the_budget_cuts_the_longest_field_with_the_cut_marked()
    {
        string[] values = [new string('a', BudgetCharacters - 2 - 100 + 1), new string('b', 100)];

        AuditEvent normalized = AuditEventValidation.Normalize(Event(values));

        Assert.Equal(BudgetCharacters - 2 - 100, normalized.Fields[0].Value.Length);
        Assert.EndsWith(AuditEventValidation.TruncationMarker, normalized.Fields[0].Value);
        Assert.Equal(values[1], normalized.Fields[1].Value);
        Assert.Equal(AuditEventValidation.MaximumPayloadBytes, PayloadBytes(normalized));
    }

    [Fact]
    public void Only_the_longest_field_is_cut_when_cutting_it_alone_fits_the_budget()
    {
        string[] values = [new string('s', 100), new string('l', 26000), new string('m', 5000)];

        AuditEvent normalized = AuditEventValidation.Normalize(Event(values));

        Assert.Equal(values[0], normalized.Fields[0].Value);
        Assert.Equal(values[2], normalized.Fields[2].Value);
        Assert.Equal(BudgetCharacters - 3 - 100 - 5000, normalized.Fields[1].Value.Length);
        Assert.Equal(
            new string('l', BudgetCharacters - 3 - 100 - 5000 - AuditEventValidation.TruncationMarker.Length) + AuditEventValidation.TruncationMarker,
            normalized.Fields[1].Value);
    }

    [Fact]
    public void Two_long_fields_are_cut_to_the_same_length_and_the_shorter_fields_are_untouched()
    {
        string[] values = [new string('a', 20000), "short", new string('b', 18000), new string('c', 2000)];

        AuditEvent normalized = AuditEventValidation.Normalize(Event(values));

        int level = (BudgetCharacters - 4 - 5 - 2000) / 2;
        Assert.Equal(level, normalized.Fields[0].Value.Length);
        Assert.Equal(level, normalized.Fields[2].Value.Length);
        Assert.EndsWith(AuditEventValidation.TruncationMarker, normalized.Fields[0].Value);
        Assert.EndsWith(AuditEventValidation.TruncationMarker, normalized.Fields[2].Value);
        Assert.Equal("short", normalized.Fields[1].Value);
        Assert.Equal(values[3], normalized.Fields[3].Value);
    }

    [Theory]
    [InlineData(1, 100000)]
    [InlineData(2, 40000)]
    [InlineData(22, 5000)]
    [InlineData(24, 2049)]
    [InlineData(30, 1500)]
    public void An_event_never_leaves_validation_over_the_budget(int fields, int length)
    {
        string[] values = [.. Enumerable.Range(0, fields).Select(index => new string((char)('a' + (index % 26)), length + index))];

        AuditEvent normalized = AuditEventValidation.Normalize(Event(values));

        Assert.InRange(PayloadBytes(normalized), 0, AuditEventValidation.MaximumPayloadBytes);
    }

    [Fact]
    public void A_cut_never_splits_a_character_outside_the_basic_plane_in_half()
    {
        // One field alone may take the whole budget less its null; the cut keeps that less the marker.
        int kept = BudgetCharacters - 1 - AuditEventValidation.TruncationMarker.Length;
        string value = new string('x', kept - 1) + "\U0001F512" + new string('y', 100);

        string cut = AuditEventValidation.Normalize(Event(value)).Fields[0].Value;

        Assert.Equal(new string('x', kept - 1) + AuditEventValidation.TruncationMarker, cut);
    }

    [Fact]
    public void An_escape_counts_at_its_escaped_length()
    {
        // Each ESC becomes the six characters \u001B, so 6,000 of them are 36,000 characters: over budget.
        string cut = AuditEventValidation.Normalize(Event(new string('\u001b', 6000))).Fields[0].Value;

        Assert.Equal(BudgetCharacters - 1, cut.Length);
        Assert.DoesNotContain('\u001b', cut);
        Assert.EndsWith(AuditEventValidation.TruncationMarker, cut);
    }

    [Fact]
    public void Fields_that_fit_have_no_length_limit()
    {
        Assert.Equal(int.MaxValue, AuditEventValidation.FieldLengthLimit([]));
        Assert.Equal(int.MaxValue, AuditEventValidation.FieldLengthLimit([BudgetCharacters - 1]));
    }

    [Fact]
    public void The_widest_declared_event_cut_everywhere_still_leaves_each_field_room_for_more_than_the_marker()
    {
        // Every field of every declared event at a million characters: the level is the budget shared
        // equally, which for the widest event must still leave a field readable beside its marker.
        int widest = AuditChannelSchema.Events.Max(declared => declared.FieldNames.Count);

        int level = AuditEventValidation.FieldLengthLimit([.. Enumerable.Repeat(1_000_000, widest)]);

        Assert.Equal((BudgetCharacters - widest) / widest, level);
        Assert.True(level > 1000, $"{widest} fields leave {level} characters each.");
    }
}
