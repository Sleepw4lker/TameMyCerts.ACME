using System.ComponentModel;
using System.Diagnostics.Tracing;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.Tests.Fakes;

namespace TameMyCerts.Acme.Server.Tests.Auditing;

/// <summary>
/// The sink a deployment runs on, observed at the transport: what it hands Event Tracing for Windows
/// is the descriptor the schema declares for the event and the payload its template has. The
/// registered channel itself is proved by the Pester tier.
/// </summary>
public sealed class EventLogAuditSinkTests
{
    private readonly string _marker = CorrelationContext.NewIdentifier();
    private readonly FakeAuditEventTransport _transport = new();

    private EventLogAuditSink Sink => new(_transport);

    private AuditEnvelope Envelope => new(_marker, "CONTOSO-ISSUING-CA", "AcmeWebServer", "1.3.6.1.4.1.311.21.8.1000.1", "thumb", "acc");

    private IReadOnlyList<(AuditEventDescriptor Descriptor, byte[] Payload)> Written => _transport.Written;

    [Fact]
    public void Writes_every_event_of_the_scheme_with_its_identifier_level_channel_and_named_fields()
    {
        Identifier identifier = new(IdentifierType.Dns, "www.example.test");
        DateTime at = new(2026, 3, 1, 12, 0, 0, DateTimeKind.Utc);
        AuditEvent stopped = AuditEvents.ServiceStoppedEvent(Envelope);
        AuditEvent[] events =
        [
            AuditEvents.AccountCreatedEvent(Envelope, "203.0.113.10", "certbot", "192.0.2.5"),
            AuditEvents.AccountKeyRolledOverEvent(Envelope, "old"),
            AuditEvents.AccountDeactivatedEvent(Envelope, 1),
            AuditEvents.DormantAccountDeletedEvent(Envelope, at, at),
            AuditEvents.CertificateIssuedEvent(Envelope, "o", [identifier], "01", "AKI", "T", 4711, 3, "h", at, "203.0.113.10", "lego", "192.0.2.5", "AGENT", "00FF", "0102", "dns-01=1"),
            AuditEvents.IssuedCertificateVerificationFailedEvent(Envelope, "o", [identifier], "01", "AKI", 4711, "h", "names differ", "RevocationFailed", "0x80070005: Access is denied."),
            AuditEvents.CertificationAuthorityDeniedEvent(Envelope, "o", [identifier], 4711, "h", 2, "denied by policy"),
            AuditEvents.SubmissionOrphanedEvent(Envelope, "o", [identifier], "h", null, at, at),
            AuditEvents.AuthorizationFailedEvent(Envelope, "a", identifier, "http-01", new ChallengeError("urn:x", "no")),
            AuditEvents.DuplicateCertificateRefusedEvent(Envelope, [identifier], "203.0.113.10", "cert-manager", "192.0.2.5", 3600),
            AuditEvents.RequestHeldPendingEvent(Envelope, "o", [identifier], 4711, "h", "Taken Under Submission"),
            AuditEvents.CertificateRevokedEvent(Envelope, "01", "AKI", "T", "o", RevocationReason.KeyCompromise, "OrderingAccount", "acc"),
            AuditEvents.RevocationRefusedEvent(Envelope, "01", "AKI", "T", "K", "NoIssuanceRecord"),
            AuditEvents.CertificationAuthorityRevocationFailedEvent(Envelope, "01", "AKI", "T", "o", RevocationReason.KeyCompromise, "OrderingAccount", "acc", unchecked((int)0x80070005), "Access is denied."),
            AuditEvents.PublishedTemplateServableEvent(Envelope, 3),
            AuditEvents.PublishedTemplateNotServableEvent(Envelope, ServabilityDefect.EnrollPermissionMissing),
            AuditEvents.ConfigurationReloadedEvent(Envelope, "x changed"),
            AuditEvents.ConfigurationReloadRejectedEvent(Envelope, "Acme:Validation", "x is not y."),
            AuditEvents.ServiceStartedEvent(Envelope, "1.0", "Windows", "BaseUrl=x", 2),
            stopped,
            AuditEvents.DatabaseCapacityWarningEvent(Envelope, 800, 1000, 80),
            AuditEvents.DatabaseCapacityFullEvent(Envelope, 1000, 1000, 100),
            AuditEvents.AuditWriteFailedEvent(Envelope, stopped, "boom"),
            AuditEvents.CertificationAuthorityUnreachableEvent(Envelope, "The RPC server is unavailable."),
            AuditEvents.CertificationAuthorityReachableEvent(Envelope, at),
            AuditEvents.CertificationAuthorityAdministrationUnusableEvent(Envelope, "Access is denied."),
            AuditEvents.CertificationAuthorityAdministrationUsableEvent(Envelope, at),
            AuditEvents.CertificationAuthorityAdministrationDeniedEvent(Envelope, "Access is denied."),
            AuditEvents.DatabaseCapacityRestoredEvent(Envelope, 900, 1000, 90, at),
            AuditEvents.DatabaseUnreachableEvent(Envelope, "A network-related or instance-specific error occurred."),
            AuditEvents.DatabaseReachableEvent(Envelope, at),
        ];

        foreach (AuditEvent auditEvent in events)
        {
            Sink.Write(auditEvent);
        }

        IReadOnlyList<(AuditEventDescriptor Descriptor, byte[] Payload)> received = Written;
        Assert.Equal(events.Select(auditEvent => auditEvent.Id), received.Select(written => (int)written.Descriptor.Id));
        Assert.Equal(AuditEvents.All.Select(definition => definition.Id), received.Select(written => (int)written.Descriptor.Id));

        for (int index = 0; index < events.Length; index++)
        {
            AuditChannelEvent declared = AuditChannelSchema.Find(events[index].Id)!;

            // The descriptor is the schema's, not a constant: the version in it is the one the event
            // is registered at (ADR 0023), the level the severity's, the channel the manifest's.
            Assert.Equal(declared.Descriptor, received[index].Descriptor);
            Assert.Equal(declared.Version, received[index].Descriptor.Version);
            Assert.Equal((byte)17, received[index].Descriptor.Channel);

            // ...and the payload is the fields, in the order the template declares them.
            Assert.Equal(
                events[index].Fields.Select((field, position) => AuditFieldValues.Parse(declared.FieldTypes[position], field.Value)),
                PayloadReader.Read(declared.FieldTypes, received[index].Payload));
        }
    }

    [Fact]
    public void Every_event_is_written_with_the_channels_keyword_bit_and_its_family_and_no_session_bit()
    {
        // The manifest gives the one channel the top keyword bit, which is how the Event Log
        // service routes the event into the channel; the family is what a subscription selects by.
        // Nothing else is set: the runtime's session bits are why events are written directly (ADR 0027).
        Sink.Write(AuditEvents.ServiceStoppedEvent(Envelope));
        Sink.Write(AuditEvents.AccountDeactivatedEvent(Envelope, 0));

        Assert.Equal(
            [0x8000000000000010UL, 0x8000000000000001UL],
            Written.Select(written => written.Descriptor.Keyword));
        Assert.Equal(
            [(ushort)AuditEventSource.Tasks.Service, (ushort)AuditEventSource.Tasks.Account],
            Written.Select(written => written.Descriptor.Task));
    }

    [Fact]
    public void A_certificate_without_an_authority_key_identifier_is_written_with_an_empty_field()
    {
        Identifier identifier = new(IdentifierType.Dns, "www.example.test");
        DateTime at = new(2026, 3, 1, 12, 0, 0, DateTimeKind.Utc);

        Sink.Write(AuditEvents.CertificateIssuedEvent(Envelope, "o", [identifier], "01", null, "T", 1, 1, "h", at, "", "", "", null, null, null, ""));
        Sink.Write(AuditEvents.IssuedCertificateVerificationFailedEvent(Envelope, "o", [identifier], "01", null, 1, "h", "m", "Revoked", ""));
        Sink.Write(AuditEvents.CertificateRevokedEvent(Envelope, "01", null, "T", "o", RevocationReason.Unspecified, "AcmeServer", "acc"));
        Sink.Write(AuditEvents.RevocationRefusedEvent(Envelope, "01", null, "T", "K", "NoIssuanceRecord"));
        Sink.Write(AuditEvents.CertificationAuthorityRevocationFailedEvent(Envelope, "01", null, "T", "o", RevocationReason.Unspecified, "AcmeServer", "acc", 1, "m"));

        Assert.Equal(5, Written.Count);
        Assert.All(Written, written =>
        {
            AuditChannelEvent declared = AuditChannelSchema.Find(written.Descriptor.Id)!;
            object[] values = PayloadReader.Read(declared.FieldTypes, written.Payload);

            Assert.Equal("", values[declared.FieldNames.ToList().IndexOf(AuditFieldNames.IssuerKeyIdentifier)]);
        });
    }

    [Fact]
    public void Severity_becomes_the_events_level()
    {
        Sink.Write(AuditEvents.ServiceStoppedEvent(Envelope));
        Sink.Write(AuditEvents.DatabaseCapacityWarningEvent(Envelope, 1, 1, 1));
        Sink.Write(AuditEvents.DatabaseCapacityFullEvent(Envelope, 1, 1, 1));

        Assert.Equal([(byte)EventLevel.Informational, (byte)EventLevel.Warning, (byte)EventLevel.Error], Written.Select(written => written.Descriptor.Level));
    }

    [Fact]
    public void Fields_are_normalised_before_the_write()
    {
        Sink.Write(AuditEvents.ConfigurationReloadedEvent(Envelope, "a,b\tc\nd"));

        (AuditEventDescriptor descriptor, byte[] payload) = Assert.Single(Written);
        Assert.Equal("a;b c d", PayloadReader.Read(AuditChannelSchema.Find(descriptor.Id)!.FieldTypes, payload)[7]);
    }

    [Fact]
    public void Numbers_are_written_typed_so_that_a_collector_compares_them_as_numbers()
    {
        Sink.Write(AuditEvents.DatabaseCapacityWarningEvent(Envelope, 850, 1000, 85));

        (AuditEventDescriptor descriptor, byte[] payload) = Assert.Single(Written);
        AuditChannelEvent declared = AuditChannelSchema.Find(descriptor.Id)!;
        object[] values = PayloadReader.Read(declared.FieldTypes, payload);
        Assert.Equal(850L, values[declared.FieldNames.ToList().IndexOf(AuditFieldNames.UsedBytes)]);
        Assert.Equal(1000L, values[declared.FieldNames.ToList().IndexOf(AuditFieldNames.LimitBytes)]);
        Assert.Equal(85.0, values[declared.FieldNames.ToList().IndexOf(AuditFieldNames.Percentage)]);
    }

    [Fact]
    public void A_number_that_does_not_parse_is_refused_rather_than_written_as_garbage()
    {
        AuditEvent wrong = AuditEvents.PublishedTemplateServableEvent(Envelope, 3) with
        {
            Fields = [.. AuditEvents.PublishedTemplateServableEvent(Envelope, 3).Fields.Take(7), new AuditField(AuditFieldNames.TemplateRevision, "three")],
        };

        Assert.Throws<FormatException>(() => Sink.Write(wrong));
        Assert.Empty(Written);
    }

    [Fact]
    public void With_nothing_listening_a_write_is_refused_rather_than_silently_dropped()
    {
        // An ETW write with no session enabled returns success and writes nothing, which is exactly
        // what an unregistered channel looks like; the guard must hear about it.
        _transport.Listening = false;

        InvalidOperationException failure = Assert.Throws<InvalidOperationException>(() => Sink.Write(AuditEvents.ServiceStoppedEvent(Envelope)));

        Assert.Contains("the channel TameMyCerts-ACME/Operational is not registered or not enabled", failure.Message);
        Assert.Empty(Written);
    }

    [Fact]
    public void A_write_Event_Tracing_for_Windows_refuses_throws_so_that_the_guard_escalates_it()
    {
        // ERROR_ARITHMETIC_OVERFLOW (534) is what an event over the 64 KB limit is answered with.
        _transport.Status = 534;

        Win32Exception failure = Assert.Throws<Win32Exception>(() => Sink.Write(AuditEvents.ServiceStoppedEvent(Envelope)));

        Assert.Equal(534, failure.NativeErrorCode);
        Assert.Contains("Writing Audit Event 5001 ServiceStopped to the channel TameMyCerts-ACME/Operational failed.", failure.Message);
    }

    [Fact]
    public void An_event_the_provider_does_not_declare_is_refused_loudly()
    {
        ArgumentException failure = Assert.Throws<ArgumentException>(() =>
            Sink.Write(new AuditEvent(4999, "Unknown", AuditEventSeverity.Informational, [])));

        Assert.Contains("4999", failure.Message);
        Assert.Empty(Written);
    }

    [Fact]
    public void An_event_with_the_wrong_number_of_fields_is_refused()
    {
        Assert.Throws<ArgumentException>(() =>
            Sink.Write(new AuditEvent(AuditEvents.ServiceStopped.Id, "ServiceStopped", AuditEventSeverity.Informational, [])));

        Assert.Empty(Written);
    }

    [Fact]
    public void An_event_with_a_field_more_than_declared_is_refused_and_not_written()
    {
        // With too few fields the field lookup refuses the event as well; one field too many is
        // what only the count check catches.
        int declared = AuditEvents.ServiceStopped.FieldNames.Count;
        AuditEvent extra = AuditEvents.ServiceStoppedEvent(Envelope) with
        {
            Fields = [.. AuditEvents.ServiceStoppedEvent(Envelope).Fields, new AuditField("Extra", "x")],
        };

        ArgumentException refused = Assert.Throws<ArgumentException>(() => Sink.Write(extra));

        Assert.StartsWith(
            $"Audit Event {AuditEvents.ServiceStopped.Id} ServiceStopped carries {declared + 1} fields; the channel declares {declared}.",
            refused.Message);
        Assert.Empty(Written);
    }

    [Fact]
    public void An_event_missing_a_declared_field_is_refused()
    {
        AuditEvent wrong = AuditEvents.ServiceStoppedEvent(Envelope) with
        {
            Fields = [.. AuditEvents.ServiceStoppedEvent(Envelope).Fields.Take(6), new AuditField("Misspelled", "x")],
        };

        ArgumentException failure = Assert.Throws<ArgumentException>(() => Sink.Write(wrong));

        Assert.Contains("Outcome", failure.Message);
        Assert.Empty(Written);
    }

    [Fact]
    public void A_certificate_for_a_hundred_names_of_the_longest_length_is_written_whole_within_the_payload_budget()
    {
        IReadOnlyList<Identifier> identifiers = LongestNames();

        Sink.Write(IssuedFor(identifiers, userAgent: "lego-cli/4.20.4 xenolf-acme/4.20.4 (release; linux; amd64)"));

        (AuditEventDescriptor descriptor, byte[] payload) = Assert.Single(Written);
        AuditChannelEvent declared = AuditChannelSchema.Find(descriptor.Id)!;
        object[] values = PayloadReader.Read(declared.FieldTypes, payload);
        Assert.InRange(payload.Length, 0, AuditEventValidation.MaximumPayloadBytes);
        Assert.Equal(Identifier.Join(identifiers), values[Position(declared, AuditFieldNames.Identifiers)]);
        Assert.Equal("dns-01=1-100", values[Position(declared, AuditFieldNames.Validation)]);
        Assert.Equal(100, values[Position(declared, AuditFieldNames.IdentifierCount)]);
        Assert.Equal(Identifier.SetHash(identifiers), values[Position(declared, AuditFieldNames.IdentifierSetHash)]);
        Assert.DoesNotContain(values.OfType<string>(), value => value.EndsWith(AuditEventValidation.TruncationMarker, StringComparison.Ordinal));
    }

    [Fact]
    public void A_huge_user_agent_beside_the_longest_names_cuts_both_to_the_same_length_and_leaves_every_other_field_whole()
    {
        IReadOnlyList<Identifier> identifiers = LongestNames();
        AuditEvent issued = IssuedFor(identifiers, userAgent: new string('u', 16 * 1024));

        Sink.Write(issued);

        (AuditEventDescriptor descriptor, byte[] payload) = Assert.Single(Written);
        AuditChannelEvent declared = AuditChannelSchema.Find(descriptor.Id)!;
        object[] values = PayloadReader.Read(declared.FieldTypes, payload);
        Assert.InRange(payload.Length, 0, AuditEventValidation.MaximumPayloadBytes);

        string written = (string)values[Position(declared, AuditFieldNames.Identifiers)];
        string userAgent = (string)values[Position(declared, AuditFieldNames.UserAgent)];
        Assert.Equal(written.Length, userAgent.Length);
        Assert.EndsWith(AuditEventValidation.TruncationMarker, written);
        Assert.EndsWith(AuditEventValidation.TruncationMarker, userAgent);
        Assert.StartsWith(written[..^AuditEventValidation.TruncationMarker.Length], Identifier.Join(identifiers), StringComparison.Ordinal);

        for (int index = 0; index < declared.FieldNames.Count; index++)
        {
            if (declared.FieldNames[index] is not AuditFieldNames.Identifiers and not AuditFieldNames.UserAgent)
            {
                Assert.Equal(AuditFieldValues.Parse(declared.FieldTypes[index], issued.Fields[index].Value), values[index]);
            }
        }
    }

    /// <summary>An Order at its cap: a hundred DNS names of 253 characters each, the longest a name may be.</summary>
    private static IReadOnlyList<Identifier> LongestNames() =>
        [.. Enumerable.Range(0, 100).Select(index =>
            new Identifier(IdentifierType.Dns, $"{index:D3}{new string('a', 60)}.{new string('b', 63)}.{new string('c', 63)}.{new string('d', 61)}"))];

    private AuditEvent IssuedFor(IReadOnlyList<Identifier> identifiers, string userAgent) =>
        AuditEvents.CertificateIssuedEvent(
            Envelope,
            "4kVcN2Ug1pS0aDqzL3wRbA",
            identifiers,
            "6100000012F1A3B4C5D6E7F80000000012F1",
            "4C2A9D8E7F6B5A493827160F1E2D3C4B5A697887",
            "9F86D081884C7D659A2FEAA0C55AD015A3BF4F1B2B0B822CD15D6C15B0F00A08",
            4711,
            100,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            new DateTime(2027, 3, 1, 12, 0, 0, DateTimeKind.Utc),
            "2001:db8:1234:5678:9abc:def0:1234:5678",
            userAgent,
            "2001:db8:1234:5678:9abc:def0:1234:5679",
            null,
            "6100000011F1A3B4C5D6E7F80000000011F1",
            "4C2A9D8E7F6B5A493827160F1E2D3C4B5A697887",
            "dns-01=1-100");

    private static int Position(AuditChannelEvent declared, string fieldName) => declared.FieldNames.ToList().IndexOf(fieldName);
}
