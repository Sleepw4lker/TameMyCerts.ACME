using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Tests.Fakes;

namespace TameMyCerts.Acme.Domain.Tests.Administration;

/// <summary>
/// The condition module's per-scope cap on one-off Admin Events: how many of a scope are written in a
/// window, and the summary of the rest once the window has ended (ADR 0009).
/// </summary>
public sealed class AdminOccurrenceCapTests
{
    private const int PerWindow = 2;

    private static readonly DateTimeOffset s_start = new(2026, 12, 5, 8, 0, 0, TimeSpan.Zero);
    private static readonly TimeSpan s_window = TimeSpan.FromHours(1);

    private readonly FakeTimeProvider _clock = new(s_start);
    private readonly FakeAdminEventSink _sink = new();
    private readonly List<AdminOccurrencesHeldBack> _summaries = [];
    private readonly AdminOccurrenceCap _cap;

    public AdminOccurrenceCapTests() =>
        _cap = new AdminOccurrenceCap(
            new AdminEventFloodControl(_sink, _clock, NullLogger<AdminEventFloodControl>.Instance),
            PerWindow,
            s_window,
            StringComparer.OrdinalIgnoreCase,
            Summary);

    [Fact]
    public void A_scope_writes_its_number_of_occurrences_in_a_window_and_holds_back_the_rest()
    {
        bool[] written = [.. Enumerable.Range(1, 4).Select(serial => Occur("CA-1", serial))];

        Assert.Equal([true, true, false, false], written);
        Assert.Equal(["1", "2"], SerialsWritten());
        Assert.Empty(_summaries);
    }

    [Fact]
    public void An_occurrence_held_back_is_not_described()
    {
        Occur("CA-1", 1);
        Occur("CA-1", 2);

        bool written = _cap.Occur("CA-1", _clock.GetUtcNow(), () => throw new InvalidOperationException("described"));

        Assert.False(written);
    }

    [Fact]
    public void The_summary_counts_what_was_held_back_once_the_window_has_ended_and_not_before()
    {
        Occur("CA-1", 1);
        _clock.Advance(TimeSpan.FromMinutes(10));
        Occur("CA-1", 2);
        Occur("CA-1", 3);
        Occur("CA-1", 4);

        _clock.Advance(TimeSpan.FromMinutes(49));
        _cap.Tick(_clock.GetUtcNow());
        Assert.Empty(_summaries);

        _clock.Advance(TimeSpan.FromMinutes(1));
        _cap.Tick(_clock.GetUtcNow());

        AdminOccurrencesHeldBack summary = Assert.Single(_summaries);
        Assert.Equal(new AdminOccurrencesHeldBack("CA-1", s_start, s_start + s_window, 2), summary);
        Assert.Equal(AdminEvents.CertificatesRequiringManualActionSuppressed.Id, _sink.Written[^1].Id);
    }

    [Fact]
    public void A_window_that_held_nothing_back_ends_without_a_summary_and_the_next_occurrence_begins_a_new_one()
    {
        Occur("CA-1", 1);
        Occur("CA-1", 2);
        _clock.Advance(s_window);

        Occur("CA-1", 3);
        Occur("CA-1", 4);
        bool held = Occur("CA-1", 5);

        Assert.False(held);
        Assert.Empty(_summaries);
        Assert.Equal(["1", "2", "3", "4"], SerialsWritten());
    }

    [Fact]
    public void An_occurrence_ends_the_windows_that_are_over_first_so_their_summaries_come_before_it()
    {
        Occur("CA-1", 1);
        Occur("CA-1", 2);
        Occur("CA-1", 3);
        _clock.Advance(s_window);

        Occur("CA-2", 4);

        Assert.Equal(
            [
                AdminEvents.CertificateRequiresManualAction.Id,
                AdminEvents.CertificateRequiresManualAction.Id,
                AdminEvents.CertificatesRequiringManualActionSuppressed.Id,
                AdminEvents.CertificateRequiresManualAction.Id,
            ],
            _sink.Written.Select(written => written.Id));
        Assert.Equal(new AdminOccurrencesHeldBack("CA-1", s_start, s_start + s_window, 1), Assert.Single(_summaries));
    }

    [Fact]
    public void Each_scope_has_a_window_of_its_own_and_scopes_compare_by_the_comparer_given()
    {
        Occur("CA-1", 1);
        Occur("ca-1", 2);
        bool sameScope = Occur("CA-1", 3);
        bool otherScope = Occur("CA-2", 4);
        _clock.Advance(s_window);
        _cap.Tick(_clock.GetUtcNow());

        Assert.False(sameScope);
        Assert.True(otherScope);
        Assert.Equal("CA-1", Assert.Single(_summaries).Scope);
    }

    [Fact]
    public void A_window_ends_at_once_when_the_clock_is_set_back_behind_its_start()
    {
        Occur("CA-1", 1);
        Occur("CA-1", 2);
        Occur("CA-1", 3);

        _cap.Tick(s_start.AddMinutes(-1));

        Assert.Equal(1, Assert.Single(_summaries).Count);
    }

    [Fact]
    public void A_cap_needs_its_flood_control_a_positive_number_and_window_its_comparer_and_its_summary()
    {
        AdminEventFloodControl floodControl = new(_sink, _clock, NullLogger<AdminEventFloodControl>.Instance);

        Assert.Throws<ArgumentNullException>(() => new AdminOccurrenceCap(null!, 1, s_window, StringComparer.Ordinal, Summary));
        Assert.Throws<ArgumentOutOfRangeException>(() => new AdminOccurrenceCap(floodControl, 0, s_window, StringComparer.Ordinal, Summary));
        Assert.Throws<ArgumentOutOfRangeException>(() => new AdminOccurrenceCap(floodControl, 1, TimeSpan.Zero, StringComparer.Ordinal, Summary));
        Assert.Throws<ArgumentNullException>(() => new AdminOccurrenceCap(floodControl, 1, s_window, null!, Summary));
        Assert.Throws<ArgumentNullException>(() => new AdminOccurrenceCap(floodControl, 1, s_window, StringComparer.Ordinal, null!));
        Assert.Throws<ArgumentNullException>(() => _cap.Occur("CA-1", s_start, null!));
    }

    private bool Occur(string scope, int serial)
    {
        DateTimeOffset now = _clock.GetUtcNow();

        return _cap.Occur(scope, now, () => AdminEvents.CertificateRequiresManualAction.Create(
            AdminEventEnvelope.ForOccurrence(AdminEventDefinition.ConditionKey("Manual", scope, serial.ToString(System.Globalization.CultureInfo.InvariantCulture)), now, CorrelationContext.None),
            scope,
            serial.ToString(System.Globalization.CultureInfo.InvariantCulture),
            AdminFieldValues.NotApplicable,
            "order1",
            "CertificateDoesNotMatchOrder",
            AdminFieldValues.NotApplicable,
            "certutil"));
    }

    private AdminEvent Summary(AdminOccurrencesHeldBack heldBack)
    {
        _summaries.Add(heldBack);

        return AdminEvents.CertificatesRequiringManualActionSuppressed.Create(
            AdminEventEnvelope.ForOccurrence(AdminEventDefinition.ConditionKey("Suppressed", heldBack.Scope), heldBack.Start, CorrelationContext.None),
            heldBack.Scope,
            AdminFieldValues.Number(heldBack.Count),
            AuditEvents.Timestamp(heldBack.End.UtcDateTime));
    }

    private List<string?> SerialsWritten() =>
        [.. _sink.Written
            .Where(written => written.Id == AdminEvents.CertificateRequiresManualAction.Id)
            .Select(written => written.Field(AdminFieldNames.CertificateSerialNumber))];
}
