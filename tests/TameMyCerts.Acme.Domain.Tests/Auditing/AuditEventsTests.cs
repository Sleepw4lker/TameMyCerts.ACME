using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;

namespace TameMyCerts.Acme.Domain.Tests.Auditing;

/// <summary>
/// The identifier scheme (ADR 0023): small flat numbers allocated in blocks per family, every
/// event carrying the common envelope first, and factories that cannot get the payload's shape
/// wrong. The documented table is the authority; the Server tests hold it and this together.
/// </summary>
public sealed class AuditEventsTests
{
    private static readonly AuditEnvelope s_envelope = new("0HN1:00000001", "CONTOSO-ISSUING-CA", "AcmeWebServer", "1.3.6.1.4.1.311.21.8.1000.1", "thumb", "acc-1");

    [Fact]
    public void Identifiers_are_unique_and_never_reused_by_a_retired_event()
    {
        IEnumerable<int> ids = AuditEvents.All.Select(definition => definition.Id);

        Assert.Equal(ids.Count(), ids.Distinct().Count());
        Assert.Empty(ids.Intersect(AuditEvents.Retired));
    }

    [Fact]
    public void Identifiers_stay_small_and_flat_so_that_every_consumer_shows_the_same_number()
    {
        // The facility, customer and reserved bits of a 32-bit event identifier are all zero when
        // the number fits the low sixteen bits.
        Assert.All(AuditEvents.All, definition => Assert.InRange(definition.Id, 1, 0xFFFF));
    }

    [Theory]
    [InlineData(nameof(AuditEvents.AccountCreated), AuditEvents.AccountLifecycleFamily)]
    [InlineData(nameof(AuditEvents.AccountKeyRolledOver), AuditEvents.AccountLifecycleFamily)]
    [InlineData(nameof(AuditEvents.AccountDeactivated), AuditEvents.AccountLifecycleFamily)]
    [InlineData(nameof(AuditEvents.CertificateIssued), AuditEvents.IssuanceFamily)]
    [InlineData(nameof(AuditEvents.IssuedCertificateVerificationFailed), AuditEvents.IssuanceFamily)]
    [InlineData(nameof(AuditEvents.CertificationAuthorityDenied), AuditEvents.IssuanceFamily)]
    [InlineData(nameof(AuditEvents.SubmissionOrphaned), AuditEvents.IssuanceFamily)]
    [InlineData(nameof(AuditEvents.AuthorizationFailed), AuditEvents.IssuanceFamily)]
    [InlineData(nameof(AuditEvents.DuplicateCertificateRefused), AuditEvents.IssuanceFamily)]
    [InlineData(nameof(AuditEvents.RequestHeldPending), AuditEvents.IssuanceFamily)]
    [InlineData(nameof(AuditEvents.CertificateRevoked), AuditEvents.RevocationFamily)]
    [InlineData(nameof(AuditEvents.RevocationRefused), AuditEvents.RevocationFamily)]
    [InlineData(nameof(AuditEvents.CertificationAuthorityRevocationFailed), AuditEvents.RevocationFamily)]
    [InlineData(nameof(AuditEvents.PublishedTemplateServable), AuditEvents.ConfigurationFamily)]
    [InlineData(nameof(AuditEvents.PublishedTemplateNotServable), AuditEvents.ConfigurationFamily)]
    [InlineData(nameof(AuditEvents.ConfigurationReloaded), AuditEvents.ConfigurationFamily)]
    [InlineData(nameof(AuditEvents.ConfigurationReloadRejected), AuditEvents.ConfigurationFamily)]
    [InlineData(nameof(AuditEvents.ServiceStarted), AuditEvents.ServiceFamily)]
    [InlineData(nameof(AuditEvents.ServiceStopped), AuditEvents.ServiceFamily)]
    [InlineData(nameof(AuditEvents.DatabaseCapacityWarning), AuditEvents.ServiceFamily)]
    [InlineData(nameof(AuditEvents.DatabaseCapacityFull), AuditEvents.ServiceFamily)]
    [InlineData(nameof(AuditEvents.AuditWriteFailed), AuditEvents.ServiceFamily)]
    [InlineData(nameof(AuditEvents.CertificationAuthorityUnreachable), AuditEvents.ServiceFamily)]
    [InlineData(nameof(AuditEvents.CertificationAuthorityReachable), AuditEvents.ServiceFamily)]
    [InlineData(nameof(AuditEvents.CertificationAuthorityAdministrationUnusable), AuditEvents.ServiceFamily)]
    [InlineData(nameof(AuditEvents.CertificationAuthorityAdministrationUsable), AuditEvents.ServiceFamily)]
    [InlineData(nameof(AuditEvents.CertificationAuthorityAdministrationDenied), AuditEvents.ServiceFamily)]
    [InlineData(nameof(AuditEvents.DatabaseCapacityRestored), AuditEvents.ServiceFamily)]
    public void Each_event_is_allocated_in_its_familys_block(string name, int family)
    {
        AuditEventDefinition definition = Assert.Single(AuditEvents.All, definition => definition.Name == name);

        Assert.Equal(family, AuditEvents.FamilyOf(definition.Id));
    }

    [Fact]
    public void Every_definition_is_listed_once_and_named_after_its_field()
    {
        IEnumerable<AuditEventDefinition> declared = typeof(AuditEvents)
            .GetFields()
            .Where(field => field.FieldType == typeof(AuditEventDefinition))
            .Select(field => (AuditEventDefinition)field.GetValue(null)!);

        Assert.Equal(declared.OrderBy(definition => definition.Id), AuditEvents.All.OrderBy(definition => definition.Id));
        Assert.All(AuditEvents.All, definition => Assert.Contains(definition.Name, typeof(AuditEvents).GetFields().Select(field => field.Name)));
    }

    [Fact]
    public void Severity_follows_the_rule_that_Error_means_an_administrator_must_act_on_this_server()
    {
        Assert.Equal(
            [
                nameof(AuditEvents.IssuedCertificateVerificationFailed),
                nameof(AuditEvents.SubmissionOrphaned),
                nameof(AuditEvents.RequestHeldPending),
                nameof(AuditEvents.CertificationAuthorityRevocationFailed),
                nameof(AuditEvents.ConfigurationReloadRejected),
                nameof(AuditEvents.DatabaseCapacityFull),
                nameof(AuditEvents.AuditWriteFailed),
                nameof(AuditEvents.DatabaseUnreachable),
            ],
            AuditEvents.All.Where(definition => definition.Severity is AuditEventSeverity.Error).Select(definition => definition.Name));
        Assert.Equal(
            [
                nameof(AuditEvents.CertificationAuthorityDenied),
                nameof(AuditEvents.AuthorizationFailed),
                nameof(AuditEvents.DuplicateCertificateRefused),
                nameof(AuditEvents.RevocationRefused),
                nameof(AuditEvents.PublishedTemplateNotServable),
                nameof(AuditEvents.DatabaseCapacityWarning),
                nameof(AuditEvents.CertificationAuthorityUnreachable),
                nameof(AuditEvents.CertificationAuthorityAdministrationUnusable),
                nameof(AuditEvents.CertificationAuthorityAdministrationDenied),
            ],
            AuditEvents.All.Where(definition => definition.Severity is AuditEventSeverity.Warning).Select(definition => definition.Name));
    }

    [Fact]
    public void Every_event_carries_the_common_envelope_first()
    {
        Assert.All(AuditEvents.All, definition =>
            Assert.Equal(AuditFieldNames.Envelope, definition.FieldNames.Take(AuditFieldNames.Envelope.Count)));
        Assert.All(AuditEvents.All, definition =>
            Assert.Equal(definition.FieldNames.Count, definition.FieldNames.Distinct().Count()));
    }

    [Fact]
    public void A_factory_builds_the_envelope_then_the_events_own_fields_in_the_declared_order()
    {
        AuditEvent auditEvent = AuditEvents.AccountCreatedEvent(s_envelope, "203.0.113.10", "certbot/2.9", "192.0.2.5");

        Assert.Equal(AuditEvents.AccountCreated.Id, auditEvent.Id);
        Assert.Equal("AccountCreated", auditEvent.Name);
        Assert.Equal(AuditEventSeverity.Informational, auditEvent.Severity);
        Assert.Equal(AuditEvents.AccountCreated.FieldNames, auditEvent.Fields.Select(field => field.Name));
        Assert.Equal(
            ["0HN1:00000001", "CONTOSO-ISSUING-CA", "AcmeWebServer", "1.3.6.1.4.1.311.21.8.1000.1", "thumb", "acc-1", "Created", "203.0.113.10", "certbot/2.9", "192.0.2.5"],
            auditEvent.Fields.Select(field => field.Value));
        Assert.Equal("acc-1", auditEvent.Field(AuditFieldNames.AccountId));
        Assert.Null(auditEvent.Field("NoSuchField"));
    }

    [Fact]
    public void A_definition_refuses_a_payload_of_the_wrong_shape_rather_than_letting_the_channel_drop_it()
    {
        Assert.Throws<ArgumentException>(() => AuditEvents.ServiceStopped.Create(s_envelope, "extra"));
    }

    [Fact]
    public void A_refusal_lists_every_field_the_definition_carries_of_its_own()
    {
        AuditEventDefinition definition = new(1999, "Example", AuditEventSeverity.Informational, "Success", ["Reason", "Detail"]);

        ArgumentException refused = Assert.Throws<ArgumentException>(() => definition.Create(s_envelope, "only one"));

        Assert.StartsWith("Audit Event 1999 Example carries 2 fields of its own (Reason, Detail); 1 values were given.", refused.Message);
    }

    [Fact]
    public void Identifiers_are_type_prefixed_sorted_and_space_separated_because_exports_are_delimited_files()
    {
        Assert.Equal(
            "dns:api.example.test dns:www.example.test ip:192.0.2.1",
            AuditEvents.Describe([
                new Identifier(IdentifierType.Dns, "www.example.test"),
                new Identifier(IdentifierType.Ip, "192.0.2.1"),
                new Identifier(IdentifierType.Dns, "api.example.test"),
            ]));
    }

    [Fact]
    public void Timestamps_are_ISO_8601_in_UTC()
    {
        Assert.Equal("2026-03-01T12:00:05Z", AuditEvents.Timestamp(new DateTime(2026, 3, 1, 12, 0, 5, DateTimeKind.Utc)));
        Assert.Equal("2026-03-01T12:00:05Z", AuditEvents.Timestamp(new DateTime(2026, 3, 1, 12, 0, 5, DateTimeKind.Unspecified)));
    }

    [Fact]
    public void Issuance_carries_the_subject_the_Template_Revision_and_who_asked()
    {
        AuditEvent auditEvent = AuditEvents.CertificateIssuedEvent(
            s_envelope,
            "order-1",
            [new Identifier(IdentifierType.Dns, "www.example.test")],
            "01AB",
            issuerKeyIdentifier: null,
            "THUMB",
            requestId: 4711,
            templateRevision: 3,
            "csrhash",
            new DateTime(2027, 3, 1, 12, 0, 0, DateTimeKind.Utc),
            "203.0.113.10",
            "lego/4.0",
            "192.0.2.5",
            requestAgentCertificateThumbprint: "AGENTTHUMB",
            predecessorSerialNumber: "00FF",
            predecessorIssuerKeyIdentifier: "0102",
            validation: "dns-01=1");

        Assert.Equal(AuditEvents.CertificateIssued.FieldNames, auditEvent.Fields.Select(field => field.Name));
        Assert.Equal("", auditEvent.Field(AuditFieldNames.IssuerKeyIdentifier));
        Assert.Equal("00FF", auditEvent.Field(AuditFieldNames.PredecessorCertificateSerialNumber));
        Assert.Equal("0102", auditEvent.Field(AuditFieldNames.PredecessorIssuerKeyIdentifier));
        Assert.Equal("dns-01=1", auditEvent.Field(AuditFieldNames.Validation));
        Assert.Equal("4711", auditEvent.Field(AuditFieldNames.RequestId));
        Assert.Equal("3", auditEvent.Field(AuditFieldNames.TemplateRevision));
        Assert.Equal("2027-03-01T12:00:00Z", auditEvent.Field(AuditFieldNames.NotAfter));
        Assert.Equal("Issued", auditEvent.Field(AuditFieldNames.Outcome));
        Assert.Equal("AGENTTHUMB", auditEvent.Field(AuditFieldNames.RequestAgentCertificateThumbprint));
        Assert.Equal("203.0.113.10", auditEvent.Field(AuditFieldNames.SourceAddress));
        Assert.Equal("192.0.2.5", auditEvent.Field(AuditFieldNames.ProxyAddress));
    }

    [Fact]
    public void Issuance_without_a_Request_Agent_Signature_carries_an_empty_thumbprint()
    {
        // Every submission against a Certificate Template that demands no signature, which is
        // almost all of them: the field is there and empty rather than absent, so that a
        // collector's schema does not change when a deployment starts signing.
        AuditEvent auditEvent = AuditEvents.CertificateIssuedEvent(
            s_envelope,
            "order-1",
            [new Identifier(IdentifierType.Dns, "www.example.test")],
            "01AB",
            issuerKeyIdentifier: "AKI",
            "THUMB",
            requestId: 4711,
            templateRevision: 3,
            "csrhash",
            new DateTime(2027, 3, 1, 12, 0, 0, DateTimeKind.Utc),
            "203.0.113.10",
            "lego/4.0",
            proxyAddress: "",
            requestAgentCertificateThumbprint: null,
            predecessorSerialNumber: null,
            predecessorIssuerKeyIdentifier: null,
            validation: "http-01=1");

        Assert.Equal(AuditEvents.CertificateIssued.FieldNames, auditEvent.Fields.Select(field => field.Name));
        Assert.Equal("", auditEvent.Field(AuditFieldNames.RequestAgentCertificateThumbprint));
    }

    [Fact]
    public void An_Order_that_named_no_Predecessor_Certificate_carries_empty_predecessor_fields()
    {
        // Every Order that is not a renewal: the fields are there and empty rather than absent, so
        // that a collector's schema does not change when a client starts sending replaces.
        AuditEvent auditEvent = AuditEvents.CertificateIssuedEvent(
            s_envelope,
            "order-1",
            [new Identifier(IdentifierType.Dns, "www.example.test")],
            "01AB",
            issuerKeyIdentifier: "AKI",
            "THUMB",
            requestId: 4711,
            templateRevision: 3,
            "csrhash",
            new DateTime(2027, 3, 1, 12, 0, 0, DateTimeKind.Utc),
            "203.0.113.10",
            "lego/4.0",
            proxyAddress: "",
            requestAgentCertificateThumbprint: "AGENTTHUMB",
            predecessorSerialNumber: null,
            predecessorIssuerKeyIdentifier: null,
            validation: "http-01=1");

        Assert.Equal(AuditEvents.CertificateIssued.FieldNames, auditEvent.Fields.Select(field => field.Name));
        Assert.Equal("", auditEvent.Field(AuditFieldNames.PredecessorCertificateSerialNumber));
        Assert.Equal("", auditEvent.Field(AuditFieldNames.PredecessorIssuerKeyIdentifier));
    }

    [Fact]
    public void A_certificate_without_an_authority_key_identifier_carries_an_empty_field_and_one_with_it_the_value()
    {
        Identifier identifier = new(IdentifierType.Dns, "www.example.test");
        DateTime at = new(2026, 3, 1, 12, 0, 0, DateTimeKind.Utc);

        foreach (string? issuerKeyIdentifier in new[] { null, "AKI" })
        {
            string expected = issuerKeyIdentifier ?? "";

            Assert.Equal(expected, AuditEvents.CertificateIssuedEvent(s_envelope, "o", [identifier], "01", issuerKeyIdentifier, "T", 1, 1, "h", at, "", "", "", null, null, null, "").Field(AuditFieldNames.IssuerKeyIdentifier));
            Assert.Equal(expected, AuditEvents.IssuedCertificateVerificationFailedEvent(s_envelope, "o", [identifier], "01", issuerKeyIdentifier, 1, "h", "m", "Revoked", "").Field(AuditFieldNames.IssuerKeyIdentifier));
            Assert.Equal(expected, AuditEvents.CertificateRevokedEvent(s_envelope, "01", issuerKeyIdentifier, "T", "o", RevocationReason.Unspecified, "AcmeServer", "acc-2").Field(AuditFieldNames.IssuerKeyIdentifier));
            Assert.Equal(expected, AuditEvents.RevocationRefusedEvent(s_envelope, "01", issuerKeyIdentifier, "T", "K", "NoIssuanceRecord").Field(AuditFieldNames.IssuerKeyIdentifier));
            Assert.Equal(expected, AuditEvents.CertificationAuthorityRevocationFailedEvent(s_envelope, "01", issuerKeyIdentifier, "T", "o", RevocationReason.Unspecified, "AcmeServer", "acc-2", 1, "m").Field(AuditFieldNames.IssuerKeyIdentifier));
        }
    }

    [Fact]
    public void The_remaining_factories_produce_the_shape_their_definition_declares()
    {
        Identifier identifier = new(IdentifierType.Dns, "www.example.test");
        DateTime at = new(2026, 3, 1, 12, 0, 0, DateTimeKind.Utc);
        AuditEvent failed = AuditEvents.ServiceStoppedEvent(s_envelope);

        (AuditEventDefinition Definition, AuditEvent Event)[] built =
        [
            (AuditEvents.AccountKeyRolledOver, AuditEvents.AccountKeyRolledOverEvent(s_envelope, "old")),
            (AuditEvents.AccountDeactivated, AuditEvents.AccountDeactivatedEvent(s_envelope, 2)),
            (AuditEvents.IssuedCertificateVerificationFailed, AuditEvents.IssuedCertificateVerificationFailedEvent(s_envelope, "o", [identifier], "01", "AKI", 1, "h", "names differ", "RevocationFailed", "0x80070005: Access is denied.")),
            (AuditEvents.CertificationAuthorityDenied, AuditEvents.CertificationAuthorityDeniedEvent(s_envelope, "o", [identifier], 1, "h", 2, "denied by policy")),
            (AuditEvents.SubmissionOrphaned, AuditEvents.SubmissionOrphanedEvent(s_envelope, "o", [identifier], "h", null, at, at.AddMinutes(5))),
            (AuditEvents.AuthorizationFailed, AuditEvents.AuthorizationFailedEvent(s_envelope, "a", identifier, "http-01", new ChallengeError("urn:x", "no"))),
            (AuditEvents.CertificateRevoked, AuditEvents.CertificateRevokedEvent(s_envelope, "01", null, "T", "o", RevocationReason.KeyCompromise, "Account", "acc-2")),
            (AuditEvents.RevocationRefused, AuditEvents.RevocationRefusedEvent(s_envelope, "01", "AKI", "T", "K", "NoIssuanceRecord")),
            (AuditEvents.PublishedTemplateServable, AuditEvents.PublishedTemplateServableEvent(s_envelope, 3)),
            (AuditEvents.PublishedTemplateNotServable, AuditEvents.PublishedTemplateNotServableEvent(s_envelope, ServabilityDefect.EnrollPermissionMissing)),
            (AuditEvents.ConfigurationReloaded, AuditEvents.ConfigurationReloadedEvent(s_envelope, "x changed")),
            (AuditEvents.ConfigurationReloadRejected, AuditEvents.ConfigurationReloadRejectedEvent(s_envelope, "Acme:Validation", "x is not y.")),
            (AuditEvents.ServiceStarted, AuditEvents.ServiceStartedEvent(s_envelope, "1.0", "Windows", "BaseUrl=x", 2)),
            (AuditEvents.ServiceStopped, failed),
            (AuditEvents.DatabaseCapacityWarning, AuditEvents.DatabaseCapacityWarningEvent(s_envelope, 800, 1000, 80)),
            (AuditEvents.DatabaseCapacityFull, AuditEvents.DatabaseCapacityFullEvent(s_envelope, 1000, 1000, 100)),
            (AuditEvents.AuditWriteFailed, AuditEvents.AuditWriteFailedEvent(s_envelope, failed, "boom")),
            (AuditEvents.DormantAccountDeleted, AuditEvents.DormantAccountDeletedEvent(s_envelope, at.AddDays(-9), at)),
            (AuditEvents.CertificationAuthorityUnreachable, AuditEvents.CertificationAuthorityUnreachableEvent(s_envelope, "The RPC server is unavailable.")),
            (AuditEvents.CertificationAuthorityReachable, AuditEvents.CertificationAuthorityReachableEvent(s_envelope, at)),
            (AuditEvents.CertificationAuthorityAdministrationUnusable, AuditEvents.CertificationAuthorityAdministrationUnusableEvent(s_envelope, "Access is denied.")),
            (AuditEvents.CertificationAuthorityAdministrationUsable, AuditEvents.CertificationAuthorityAdministrationUsableEvent(s_envelope, at.AddHours(1))),
            (AuditEvents.CertificationAuthorityAdministrationDenied, AuditEvents.CertificationAuthorityAdministrationDeniedEvent(s_envelope, "Access is denied.")),
            (AuditEvents.DuplicateCertificateRefused, AuditEvents.DuplicateCertificateRefusedEvent(s_envelope, [identifier], "203.0.113.10", "cert-manager", "", 3600)),
            (AuditEvents.DatabaseCapacityRestored, AuditEvents.DatabaseCapacityRestoredEvent(s_envelope, 900, 1000, 90, at.AddHours(2))),
            (AuditEvents.RequestHeldPending, AuditEvents.RequestHeldPendingEvent(s_envelope, "o", [identifier], 4711, "h", "Taken Under Submission")),
            (AuditEvents.CertificationAuthorityRevocationFailed, AuditEvents.CertificationAuthorityRevocationFailedEvent(s_envelope, "01", "AKI", "T", "o", RevocationReason.KeyCompromise, "Account", "acc-2", unchecked((int)0x80070005), "Access is denied.")),
        ];

        Assert.All(built, pair =>
        {
            Assert.Equal(pair.Definition.Id, pair.Event.Id);
            Assert.Equal(pair.Definition.Name, pair.Event.Name);
            Assert.Equal(pair.Definition.Severity, pair.Event.Severity);
            Assert.Equal(pair.Definition.FieldNames, pair.Event.Fields.Select(field => field.Name));
        });
        Assert.Equal("EnrollPermissionMissing", built[9].Event.Field(AuditFieldNames.Reason));
        Assert.Equal("1", built[6].Event.Field(AuditFieldNames.ReasonCode));
        Assert.Equal("0x80070005", built[^1].Event.Field(AuditFieldNames.HResult));
        Assert.Equal("KeyCompromise", built[6].Event.Field(AuditFieldNames.Reason));
        Assert.All(built, pair => Assert.Equal(pair.Definition.Outcome, pair.Event.Field(AuditFieldNames.Outcome)));
        Assert.Equal("Acme:Validation", built[11].Event.Field(AuditFieldNames.Section));
        Assert.Equal("80.0", built[14].Event.Field(AuditFieldNames.Percentage));
        Assert.Equal("5001", built[16].Event.Field(AuditFieldNames.FailedEventId));
        Assert.Equal("2026-03-01T12:05:00Z", built[4].Event.Field(AuditFieldNames.DetectedAt));
        Assert.Equal("2026-02-20T12:00:00Z", built[17].Event.Field(AuditFieldNames.CreatedAt));
        Assert.Equal("2026-03-01T12:00:00Z", built[19].Event.Field(AuditFieldNames.UnreachableSince));
        Assert.Equal("2026-03-01T13:00:00Z", built[21].Event.Field(AuditFieldNames.UnusableSince));
        Assert.Equal("2026-03-01T12:00:00Z", built[17].Event.Field(AuditFieldNames.LastSeenAt));
        Assert.Equal("90.0", built[24].Event.Field(AuditFieldNames.Percentage));
        Assert.Equal("2026-03-01T14:00:00Z", built[24].Event.Field(AuditFieldNames.FullSince));
    }

    [Fact]
    public void A_Certification_Authority_becoming_unreachable_and_reachable_again_report_those_outcomes()
    {
        Assert.Equal("Unreachable", AuditEvents.CertificationAuthorityUnreachable.Outcome);
        Assert.Equal("Reachable", AuditEvents.CertificationAuthorityReachable.Outcome);
    }

    [Fact]
    public void Every_event_that_lists_an_Orders_Identifiers_carries_their_count_and_the_Issuance_Records_set_hash()
    {
        // The count and the hash survive a cut Identifiers field, and the hash is the very value the
        // Issuance Record stores, so an analyst goes from the event straight to the record.
        Identifier[] identifiers =
        [
            new(IdentifierType.Ip, "192.0.2.10"),
            new(IdentifierType.Dns, "www.example.test"),
            new(IdentifierType.Dns, "*.example.test"),
        ];
        DateTime at = new(2027, 3, 1, 12, 0, 0, DateTimeKind.Utc);
        AuditEvent[] events =
        [
            AuditEvents.CertificateIssuedEvent(s_envelope, "o", identifiers, "01", "AKI", "T", 1, 1, "h", at, "", "", "", null, null, null, "dns-01=1-2 http-01=3"),
            AuditEvents.IssuedCertificateVerificationFailedEvent(s_envelope, "o", identifiers, "01", "AKI", 1, "h", "m", "Revoked", ""),
            AuditEvents.CertificationAuthorityDeniedEvent(s_envelope, "o", identifiers, 1, "h", 2, "denied"),
            AuditEvents.SubmissionOrphanedEvent(s_envelope, "o", identifiers, "h", null, at, at),
            AuditEvents.DuplicateCertificateRefusedEvent(s_envelope, identifiers, "203.0.113.10", "lego", "", 60),
            AuditEvents.RequestHeldPendingEvent(s_envelope, "o", identifiers, 1, "h", "Taken Under Submission"),
        ];

        Assert.All(events, auditEvent =>
        {
            Assert.Equal("dns:*.example.test dns:www.example.test ip:192.0.2.10", auditEvent.Field(AuditFieldNames.Identifiers));
            Assert.Equal("3", auditEvent.Field(AuditFieldNames.IdentifierCount));
            Assert.Equal(Identifier.SetHash(identifiers), auditEvent.Field(AuditFieldNames.IdentifierSetHash));
        });
        Assert.Equal(
            [AuditEvents.CertificateIssued.Id, AuditEvents.IssuedCertificateVerificationFailed.Id, AuditEvents.CertificationAuthorityDenied.Id, AuditEvents.SubmissionOrphaned.Id, AuditEvents.DuplicateCertificateRefused.Id, AuditEvents.RequestHeldPending.Id],
            AuditEvents.All.Where(definition => definition.FieldNames.Contains(AuditFieldNames.Identifiers)).Select(definition => definition.Id));
        Assert.All(
            AuditEvents.All.Where(definition => definition.FieldNames.Contains(AuditFieldNames.Identifiers)),
            definition => Assert.Equal([AuditFieldNames.IdentifierCount, AuditFieldNames.IdentifierSetHash], definition.FieldNames.TakeLast(2)));
    }
}
