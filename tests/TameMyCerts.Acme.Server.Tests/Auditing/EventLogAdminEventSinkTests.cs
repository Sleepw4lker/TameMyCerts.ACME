using System.ComponentModel;
using System.Diagnostics.Tracing;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.Tests.Fakes;

namespace TameMyCerts.Acme.Server.Tests.Auditing;

/// <summary>
/// The Admin Event sink a deployment runs on, observed at the transport: each Admin Event goes to
/// the provider's Admin channel with the descriptor the schema declares for it, and an event of the
/// other channel is refused by either sink (ADR 0009, ADR 0027). The registered channel itself is
/// proved by the Pester tier.
/// </summary>
public sealed class EventLogAdminEventSinkTests
{
    private static readonly DateTimeOffset s_windowStart = new(2026, 12, 5, 8, 0, 0, TimeSpan.Zero);

    private readonly FakeAuditEventTransport _transport = new();

    private EventLogAdminEventSink Sink => new(_transport);

    private static AdminEvent Summary => AdminEvents.AdminEventsSuppressedEvent(
        s_windowStart,
        s_windowStart.AddHours(1),
        new Dictionary<int, int> { [6001] = 12, [6100] = 3 });

    private static AdminEvent Sample(AdminEventDefinition definition)
    {
        AuditChannelEvent declared = AuditChannelSchema.Find(definition.Id)!;

        return definition.Create(
            AdminEventEnvelope.ForAggregate($"{definition.Name}/sample", s_windowStart, "0123456789abcdef", ["a1", "a2"]),
            [.. declared.FieldTypes.Skip(AdminFieldNames.Envelope.Count).Select(type => type == typeof(string) ? "value" : "42")]);
    }

    [Fact]
    public void Writes_every_Admin_Event_of_the_scheme_to_the_Admin_channel_with_its_descriptor_and_named_fields()
    {
        // One of each, its own fields filled with a value of the type the channel declares for them.
        AdminEvent[] events =
        [
            .. AdminEvents.All.Select(definition => definition.Id == AdminEvents.AdminEventsSuppressed.Id
                ? Summary
                : definition.Create(
                    AdminEventEnvelope.ForOccurrence(definition.Name, s_windowStart, "0123456789abcdef"),
                    [.. AuditChannelSchema.Find(definition.Id)!.FieldTypes.Skip(AdminFieldNames.Envelope.Count).Select(SampleOf)])),
        ];

        foreach (AdminEvent adminEvent in events)
        {
            Sink.Write(adminEvent);
        }

        Assert.Equal(AdminEvents.All.Select(definition => definition.Id), _transport.Written.Select(written => (int)written.Descriptor.Id));

        for (int index = 0; index < events.Length; index++)
        {
            AuditChannelEvent declared = AuditChannelSchema.Find(events[index].Id)!;
            (AuditEventDescriptor descriptor, byte[] payload) = _transport.Written[index];

            Assert.Equal(declared.Descriptor, descriptor);
            Assert.Equal((byte)EventChannel.Admin, descriptor.Channel);
            Assert.Equal(
                events[index].Fields.Select((field, position) => AuditFieldValues.Parse(declared.FieldTypes[position], field.Value)),
                PayloadReader.Read(declared.FieldTypes, payload));
        }
    }

    private static string SampleOf(Type type) =>
        type == typeof(int) ? "7" : type == typeof(long) ? "8" : type == typeof(double) ? "9.5" : "x";

    /// <summary>The egress aggregator's events, 6440 to 6445, as it builds them.</summary>
    private static IEnumerable<AdminEvent> ValidationEvents()
    {
        var aggregate = AdminEventEnvelope.ForAggregate("ValidationConnectionsFailing", s_windowStart, "0123456789abcdef", ["authz-1", "authz-2"]);
        var clear = AdminEventEnvelope.ForOccurrence("ValidationConnectionsFailing", s_windowStart, "0123456789abcdef");

        yield return AdminEvents.ValidationConnectionsFailing.Create(aggregate, "40", "1", "37", "5", "4", "connect-timeout=30 host-unreachable=7");
        yield return AdminEvents.ValidationConnectionsRestored.Create(clear, "41", "5", "Recovered");
        yield return AdminEvents.ValidationDnsQueriesFailing.Create(aggregate, "20", "0", "20", "3", "6", "dns-no-answer=20");
        yield return AdminEvents.ValidationDnsQueriesRestored.Create(clear, "21", "1", "Recovered");
        yield return AdminEvents.ValidationIpv6ConnectionsFailing.Create(aggregate, "9", "4", "3", "connect-timeout=9");
        yield return AdminEvents.ValidationIpv6ConnectionsRestored.Create(clear, "0", "NothingMeasured");
    }

    [Fact]
    public void A_Certification_Authority_Admin_Event_carries_its_area_as_keyword_and_task()
    {
        Sink.Write(AdminEvents.CertificationAuthorityCallHung.Create(
            AdminEventEnvelope.ForOccurrence(@"CertificationAuthorityCallHung/ca.example.test\CONTOSO-ISSUING-CA", s_windowStart, "0123456789abcdef"),
            @"ca.example.test\CONTOSO-ISSUING-CA",
            "1",
            "4"));

        (AuditEventDescriptor descriptor, _) = Assert.Single(_transport.Written);
        Assert.Equal(0x4000000000000020UL, descriptor.Keyword);
        Assert.Equal((ushort)AuditEventSource.Tasks.CertificationAuthority, descriptor.Task);
        Assert.Equal((byte)EventLevel.Warning, descriptor.Level);
    }

    [Fact]
    public void A_Validation_Admin_Event_carries_the_Validation_area_as_its_keyword_and_task()
    {
        Sink.Write(ValidationEvents().First());

        (AuditEventDescriptor descriptor, _) = Assert.Single(_transport.Written);
        Assert.Equal(0x4000000000000200UL, descriptor.Keyword);
        Assert.Equal((ushort)AuditEventSource.Tasks.Validation, descriptor.Task);
        Assert.Equal((byte)EventLevel.Warning, descriptor.Level);
    }

    [Fact]
    public void An_Admin_Event_carries_the_Admin_channel_s_keyword_bit_and_its_area_and_no_session_bit()
    {
        Sink.Write(Summary);

        (AuditEventDescriptor descriptor, _) = Assert.Single(_transport.Written);
        Assert.Equal(0x4000000000000400UL, descriptor.Keyword);
        Assert.Equal((ushort)AuditEventSource.Tasks.SinksAndCertificates, descriptor.Task);
        Assert.Equal((byte)EventLevel.Warning, descriptor.Level);
    }

    [Fact]
    public void Fields_are_held_to_the_same_rules_as_an_Audit_Event_s()
    {
        AdminEvent withCommas = Summary with
        {
            Fields = [.. Summary.Fields.Select(field => field.Name == AdminFieldNames.Condition ? field with { Value = "a,b\tc" } : field)],
        };

        Sink.Write(withCommas);

        AuditChannelEvent declared = AuditChannelSchema.Find(AdminEvents.AdminEventsSuppressed.Id)!;
        Assert.Equal("a;b c", PayloadReader.Read(declared.FieldTypes, Assert.Single(_transport.Written).Payload)[3]);
    }

    [Fact]
    public void An_Audit_Event_handed_to_the_Admin_sink_is_refused()
    {
        AuditEvent stopped = AuditEvents.ServiceStoppedEvent(AuditEnvelope.ForService("x"));

        ArgumentException refused = Assert.Throws<ArgumentException>(() =>
            Sink.Write(new AdminEvent(stopped.Id, stopped.Name, AdminEventLevel.Information, stopped.Fields)));

        Assert.StartsWith($"Admin Event {stopped.Id} ServiceStopped is declared for the Operational channel, not the Admin channel.", refused.Message);
        Assert.Empty(_transport.Written);
    }

    [Fact]
    public void An_Admin_Event_handed_to_the_audit_sink_is_refused()
    {
        AdminEvent summary = Summary;

        ArgumentException refused = Assert.Throws<ArgumentException>(() =>
            new EventLogAuditSink(_transport).Write(new AuditEvent(summary.Id, summary.Name, AuditEventSeverity.Warning, summary.Fields)));

        Assert.StartsWith($"Audit Event {summary.Id} {summary.Name} is declared for the Admin channel, not the Operational channel.", refused.Message);
        Assert.Empty(_transport.Written);
    }

    [Fact]
    public void An_Admin_Event_the_provider_does_not_declare_is_refused()
    {
        Assert.Throws<ArgumentException>(() =>
            Sink.Write(new AdminEvent(6999, "Unknown", AdminEventLevel.Warning, [])));

        Assert.Empty(_transport.Written);
    }

    [Fact]
    public void With_nothing_listening_to_the_Admin_channel_a_write_is_refused_and_names_it()
    {
        _transport.Listening = false;

        InvalidOperationException failure = Assert.Throws<InvalidOperationException>(() => Sink.Write(Summary));

        Assert.Contains("the channel TameMyCerts-ACME/Admin is not registered or not enabled", failure.Message);
    }

    [Fact]
    public void A_write_Event_Tracing_for_Windows_refuses_throws_and_names_the_Admin_channel()
    {
        _transport.Status = 534;

        Win32Exception failure = Assert.Throws<Win32Exception>(() => Sink.Write(Summary));

        Assert.Equal(534, failure.NativeErrorCode);
        Assert.Contains("Writing Admin Event 6500 AdminEventsSuppressed to the channel TameMyCerts-ACME/Admin failed.", failure.Message);
    }
}
