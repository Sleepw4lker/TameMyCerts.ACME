using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;

namespace TameMyCerts.Acme.Domain.Tests.Administration;

/// <summary>
/// The Admin Event scheme and the message contract's values (ADR 0009, ADR 0023): the range and its
/// areas, the envelope every event starts with, and the shape each definition enforces.
/// </summary>
public sealed class AdminEventsTests
{
    private static readonly DateTimeOffset s_since = new(2026, 12, 5, 7, 30, 0, TimeSpan.FromHours(1));

    [Fact]
    public void Every_Admin_Event_is_in_the_range_6000_to_6999_in_an_area_and_listed_once_in_order()
    {
        Assert.NotEmpty(AdminEvents.All);
        Assert.Equal(AdminEvents.All.Select(definition => definition.Id).Order(), AdminEvents.All.Select(definition => definition.Id));
        Assert.Equal(AdminEvents.All.Count, AdminEvents.All.Select(definition => definition.Id).Distinct().Count());
        Assert.All(AdminEvents.All, definition =>
        {
            Assert.InRange(definition.Id, AdminEvents.FirstId, AdminEvents.LastId);
            Assert.Contains(AdminEvents.AreaOf(definition.Id), AdminEvents.Areas);
        });
        Assert.Empty(AdminEvents.Retired);
    }

    [Fact]
    public void Every_condition_event_has_its_clearing_event_and_every_one_off_is_listed()
    {
        // An event begins a condition, clears one, or is a one-off: never two of these, and never
        // none, so that a new condition cannot be declared without the event that clears it.
        int[] raising = [.. AdminEvents.ClearingOf.Keys];
        int[] clearing = [.. AdminEvents.ClearingOf.Values.Distinct()];
        var byId = AdminEvents.All.ToDictionary(definition => definition.Id);

        Assert.Empty(raising.Intersect(clearing));
        Assert.Empty(raising.Intersect(AdminEvents.OneOffs));
        Assert.Empty(clearing.Intersect(AdminEvents.OneOffs));
        Assert.Equal(byId.Keys.Order(), raising.Concat(clearing).Concat(AdminEvents.OneOffs).Order());

        Assert.All(clearing, id => Assert.Equal(AdminEventLevel.Information, byId[id].Level));
        Assert.All(raising, id => Assert.NotEqual(AdminEventLevel.Information, byId[id].Level));
        Assert.All(AdminEvents.ClearingOf, pair => Assert.Equal(AdminEvents.AreaOf(pair.Key), AdminEvents.AreaOf(pair.Value)));
        Assert.Equal(AdminEvents.HttpsCertificateRenewed.Id, AdminEvents.ClearingOf[AdminEvents.HttpsCertificateExpired.Id]);
    }

    [Fact]
    public void The_areas_are_the_hundreds_from_6000_to_6600()
    {
        Assert.Equal([6000, 6100, 6200, 6300, 6400, 6500, 6600], AdminEvents.Areas);
        Assert.Equal(6000, AdminEvents.FirstId);
        Assert.Equal(6999, AdminEvents.LastId);
        Assert.Equal(6400, AdminEvents.AreaOf(6417));
    }

    [Fact]
    public void Every_Admin_Event_starts_with_the_envelope_the_message_contract_names()
    {
        Assert.Equal(["CorrelationId", "SampleIds", "Since", "Condition"], AdminFieldNames.Envelope);
        Assert.All(AdminEvents.All, definition => Assert.Equal(AdminFieldNames.Envelope, definition.FieldNames.Take(4)));
    }

    [Fact]
    public void A_single_occurrence_carries_its_correlation_identifier_and_no_samples()
    {
        AdminEventDefinition definition = new(6001, "Example", AdminEventLevel.Warning, ["Reason"]);

        AdminEvent adminEvent = definition.Create(AdminEventEnvelope.ForOccurrence("example/one", s_since, "0123456789abcdef"), "because");

        Assert.Equal(6001, adminEvent.Id);
        Assert.Equal("Example", adminEvent.Name);
        Assert.Equal(AdminEventLevel.Warning, adminEvent.Level);
        Assert.Equal("example/one", adminEvent.Condition);
        Assert.Equal(
            [
                new AuditField("CorrelationId", "0123456789abcdef"),
                new AuditField("SampleIds", string.Empty),
                new AuditField("Since", "2026-12-05T06:30:00Z"),
                new AuditField("Condition", "example/one"),
                new AuditField("Reason", "because"),
            ],
            adminEvent.Fields);
    }

    [Fact]
    public void An_aggregate_carries_at_most_three_sample_identifiers()
    {
        AdminEventDefinition definition = new(6001, "Example", AdminEventLevel.Warning, []);

        AdminEvent adminEvent = definition.Create(AdminEventEnvelope.ForAggregate("example/many", s_since, CorrelationContext.None, ["a1", "a2", "a3", "a4"]));

        Assert.Equal(3, AdminEventEnvelope.MaximumSampleIds);
        Assert.Equal("a1 a2 a3", adminEvent.Field(AdminFieldNames.SampleIds));
        Assert.Equal("-", adminEvent.Field(AdminFieldNames.CorrelationId));
    }

    [Fact]
    public void A_definition_refuses_values_that_do_not_match_its_own_fields()
    {
        AdminEventDefinition definition = new(6001, "Example", AdminEventLevel.Warning, ["Reason"]);

        ArgumentException refused = Assert.Throws<ArgumentException>(() => definition.Create(AdminEventEnvelope.ForOccurrence("example", s_since, "-")));

        Assert.StartsWith("Admin Event 6001 Example carries 1 fields of its own (Reason); 0 values were given.", refused.Message);
    }

    [Fact]
    public void A_refusal_names_every_field_the_definition_carries_of_its_own()
    {
        AdminEventDefinition definition = new(6001, "Example", AdminEventLevel.Warning, ["Reason", "Detail"]);

        ArgumentException refused = Assert.Throws<ArgumentException>(() => definition.Create(AdminEventEnvelope.ForOccurrence("example", s_since, "-"), "only one"));

        Assert.StartsWith("Admin Event 6001 Example carries 2 fields of its own (Reason, Detail); 1 values were given.", refused.Message);
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    public void A_definition_refuses_a_condition_without_a_key(string condition)
    {
        AdminEventDefinition definition = new(6001, "Example", AdminEventLevel.Warning, []);

        Assert.ThrowsAny<ArgumentException>(() => definition.Create(AdminEventEnvelope.ForOccurrence(condition, s_since, "-")));
    }

    [Fact]
    public void An_event_without_a_condition_field_has_an_empty_condition()
    {
        AdminEvent adminEvent = new(6001, "Example", AdminEventLevel.Warning, []);

        Assert.Equal(string.Empty, adminEvent.Condition);
        Assert.Null(adminEvent.Field(AdminFieldNames.Since));
    }

    [Fact]
    public void The_suppression_summary_counts_every_event_held_back_and_names_each_identifier_with_its_count()
    {
        AdminEvent summary = AdminEvents.AdminEventsSuppressedEvent(
            s_since,
            s_since.AddHours(1),
            new Dictionary<int, int> { [6100] = 3, [6001] = 12 });

        Assert.Equal(6500, summary.Id);
        Assert.Equal("AdminEventsSuppressed", summary.Name);
        Assert.Equal(AdminEventLevel.Warning, summary.Level);
        Assert.Equal("AdminEventsSuppressed", summary.Condition);
        Assert.Equal("15", summary.Field(AdminFieldNames.SuppressedEvents));
        Assert.Equal("2026-12-05T07:30:00Z", summary.Field(AdminFieldNames.Until));
        Assert.Equal("6001=12 6100=3", summary.Field(AdminFieldNames.SuppressedEventIds));
        Assert.Equal("-", summary.Field(AdminFieldNames.CorrelationId));
    }
}
