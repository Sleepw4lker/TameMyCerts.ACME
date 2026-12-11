using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;

namespace TameMyCerts.Acme.Domain.Auditing;

/// <summary>
/// The identifier scheme: every Audit Event the ACME Server writes, with its permanent identifier,
/// name, severity, outcome and payload, and the factory that builds it.
/// </summary>
/// <remarks>
/// <para>
/// What is here is derived from the rule in ADR 0009 — a state change affecting certificate
/// trust, Account identity, or the set of Published Templates exposed — not from an ad hoc list.
/// Identifiers are allocated in blocks of a thousand per family with the numbering left sparse,
/// so that an analyst reading an alert knows the family before consulting anything (ADR 0023).
/// They are small and flat, with the facility, customer and reserved bits zero, so the number
/// seen in Event Viewer is the number in the documentation and in every collector.
/// </para>
/// <para>
/// The scheme is append-only. An identifier is never reused and never changes meaning; a payload
/// change bumps the version the Windows Event Log sink declares for it; a retired event stays
/// here marked as no longer logged. <c>docs/operations/audit-events.md</c> is the table that is
/// the authority, and a test holds this class, the sink's manifest and the table together.
/// </para>
/// <para>
/// Severity follows one principle: Error means an administrator must act on this server. Field
/// values are strings here; the sink types the numeric ones for the channel.
/// </para>
/// </remarks>
public static class AuditEvents
{
    /// <summary>The first identifier of the account lifecycle family: creation, key rollover, deactivation.</summary>
    public const int AccountLifecycleFamily = 1000;

    /// <summary>The first identifier of the issuance family, Validation's terminal failure included.</summary>
    public const int IssuanceFamily = 2000;

    /// <summary>The first identifier of the revocation family.</summary>
    public const int RevocationFamily = 3000;

    /// <summary>The first identifier of the configuration family.</summary>
    public const int ConfigurationFamily = 4000;

    /// <summary>The first identifier of the service family.</summary>
    public const int ServiceFamily = 5000;

    /// <summary>The size of a family's block: identifiers of one family share the thousands digit.</summary>
    public const int FamilyBlockSize = 1000;

    // Account lifecycle.

    /// <summary>Event 1000: a key registered an Account.</summary>
    public static readonly AuditEventDefinition AccountCreated = new(
        // Stryker disable once Arithmetic: minus zero is plus zero
        AccountLifecycleFamily + 0,
        nameof(AccountCreated),
        AuditEventSeverity.Informational,
        "Created",
        [AuditFieldNames.SourceAddress, AuditFieldNames.UserAgent, AuditFieldNames.ProxyAddress]);

    /// <summary>Event 1001: an Account became another key (RFC 8555 §7.3.5). Its URL does not change.</summary>
    public static readonly AuditEventDefinition AccountKeyRolledOver = new(
        AccountLifecycleFamily + 1,
        nameof(AccountKeyRolledOver),
        AuditEventSeverity.Informational,
        "RolledOver",
        [AuditFieldNames.PreviousAccountThumbprint]);

    /// <summary>Event 1002: an Account was deactivated, and its pending Authorizations with it.</summary>
    public static readonly AuditEventDefinition AccountDeactivated = new(
        AccountLifecycleFamily + 2,
        nameof(AccountDeactivated),
        AuditEventSeverity.Informational,
        "Deactivated",
        [AuditFieldNames.DeactivatedAuthorizations]);

    /// <summary>
    /// Event 1003: the retention sweep deleted an Account that held nothing and whose key had signed
    /// nothing for the dormancy period (ADR 0021). Its URL is never served again.
    /// </summary>
    public static readonly AuditEventDefinition DormantAccountDeleted = new(
        AccountLifecycleFamily + 3,
        nameof(DormantAccountDeleted),
        AuditEventSeverity.Informational,
        "Deleted",
        [AuditFieldNames.CreatedAt, AuditFieldNames.LastSeenAt]);

    // Issuance.

    /// <summary>Event 2000: a certificate was issued, and an Issuance Record links it to the Account.</summary>
    public static readonly AuditEventDefinition CertificateIssued = new(
        IssuanceFamily + 0,
        nameof(CertificateIssued),
        AuditEventSeverity.Informational,
        "Issued",
        [
            AuditFieldNames.OrderId,
            AuditFieldNames.Identifiers,
            AuditFieldNames.CertificateSerialNumber,
            AuditFieldNames.IssuerKeyIdentifier,
            AuditFieldNames.CertificateThumbprint,
            AuditFieldNames.RequestId,
            AuditFieldNames.TemplateRevision,
            AuditFieldNames.CsrHash,
            AuditFieldNames.NotAfter,
            AuditFieldNames.SourceAddress,
            AuditFieldNames.UserAgent,
            AuditFieldNames.RequestAgentCertificateThumbprint,
            AuditFieldNames.PredecessorCertificateSerialNumber,
            AuditFieldNames.PredecessorIssuerKeyIdentifier,
            AuditFieldNames.Validation,
            AuditFieldNames.ProxyAddress,
            AuditFieldNames.IdentifierCount,
            AuditFieldNames.IdentifierSetHash,
        ]);

    /// <summary>
    /// Event 2001: the Certification Authority issued a certificate that does not match the Order, and
    /// the ACME Server revoked it instead of delivering it, or tried to.
    /// </summary>
    public static readonly AuditEventDefinition IssuedCertificateVerificationFailed = new(
        IssuanceFamily + 1,
        nameof(IssuedCertificateVerificationFailed),
        AuditEventSeverity.Error,
        "Rejected",
        [
            AuditFieldNames.OrderId,
            AuditFieldNames.Identifiers,
            AuditFieldNames.CertificateSerialNumber,
            AuditFieldNames.IssuerKeyIdentifier,
            AuditFieldNames.RequestId,
            AuditFieldNames.CsrHash,
            AuditFieldNames.Mismatch,
            AuditFieldNames.RevocationOutcome,
            AuditFieldNames.RevocationFailureReason,
            AuditFieldNames.IdentifierCount,
            AuditFieldNames.IdentifierSetHash,
        ]);

    /// <summary>Event 2002: the Certification Authority denied the request, and the Order failed.</summary>
    public static readonly AuditEventDefinition CertificationAuthorityDenied = new(
        IssuanceFamily + 2,
        nameof(CertificationAuthorityDenied),
        AuditEventSeverity.Warning,
        "Denied",
        [
            AuditFieldNames.OrderId,
            AuditFieldNames.Identifiers,
            AuditFieldNames.RequestId,
            AuditFieldNames.CsrHash,
            AuditFieldNames.DispositionCode,
            AuditFieldNames.DispositionMessage,
            AuditFieldNames.IdentifierCount,
            AuditFieldNames.IdentifierSetHash,
        ]);

    /// <summary>
    /// Event 2003: a submission's outcome was never recorded, so a certificate may exist at the
    /// Certification Authority with no Issuance Record. Only an administrator can revoke it.
    /// </summary>
    public static readonly AuditEventDefinition SubmissionOrphaned = new(
        IssuanceFamily + 3,
        nameof(SubmissionOrphaned),
        AuditEventSeverity.Error,
        "Orphaned",
        [
            AuditFieldNames.OrderId,
            AuditFieldNames.Identifiers,
            AuditFieldNames.CsrHash,
            AuditFieldNames.CertificateSerialNumber,
            AuditFieldNames.SubmittedAt,
            AuditFieldNames.DetectedAt,
            AuditFieldNames.IdentifierCount,
            AuditFieldNames.IdentifierSetHash,
        ]);

    /// <summary>Event 2004: an Authorization failed for good, its Challenge's retries exhausted. Single attempts are not audited.</summary>
    public static readonly AuditEventDefinition AuthorizationFailed = new(
        IssuanceFamily + 4,
        nameof(AuthorizationFailed),
        AuditEventSeverity.Warning,
        "Failed",
        [
            AuditFieldNames.AuthorizationId,
            AuditFieldNames.Identifier,
            AuditFieldNames.ChallengeType,
            AuditFieldNames.ErrorType,
            AuditFieldNames.ErrorDetail,
        ]);

    /// <summary>
    /// Event 2005: a newOrder was refused because certificates for exactly its Identifiers had
    /// already been issued as often as the duplicate certificate limit allows (ADR 0076). Written
    /// so that a client that keeps ordering the same certificate can be found by its address and
    /// agent; the envelope names the Account that asked.
    /// </summary>
    public static readonly AuditEventDefinition DuplicateCertificateRefused = new(
        IssuanceFamily + 5,
        nameof(DuplicateCertificateRefused),
        AuditEventSeverity.Warning,
        "Refused",
        [
            AuditFieldNames.Identifiers,
            AuditFieldNames.SourceAddress,
            AuditFieldNames.UserAgent,
            AuditFieldNames.RetryAfterSeconds,
            AuditFieldNames.ProxyAddress,
            AuditFieldNames.IdentifierCount,
            AuditFieldNames.IdentifierSetHash,
        ]);

    /// <summary>
    /// Event 2006: the Certification Authority held the request for manager approval instead of
    /// issuing, and the Order failed. The request stays pending there; should anyone approve it, a
    /// certificate would exist that no Issuance Record accounts for, so it is to be denied by hand.
    /// </summary>
    public static readonly AuditEventDefinition RequestHeldPending = new(
        IssuanceFamily + 6,
        nameof(RequestHeldPending),
        AuditEventSeverity.Error,
        "Pending",
        [
            AuditFieldNames.OrderId,
            AuditFieldNames.Identifiers,
            AuditFieldNames.RequestId,
            AuditFieldNames.CsrHash,
            AuditFieldNames.DispositionMessage,
            AuditFieldNames.IdentifierCount,
            AuditFieldNames.IdentifierSetHash,
        ]);

    // Revocation.

    /// <summary>Event 3000: the Certification Authority revoked a certificate this ACME Server issued.</summary>
    public static readonly AuditEventDefinition CertificateRevoked = new(
        RevocationFamily + 0,
        nameof(CertificateRevoked),
        AuditEventSeverity.Informational,
        "Revoked",
        [
            AuditFieldNames.CertificateSerialNumber,
            AuditFieldNames.IssuerKeyIdentifier,
            AuditFieldNames.CertificateThumbprint,
            AuditFieldNames.OrderId,
            AuditFieldNames.ReasonCode,
            AuditFieldNames.Reason,
            AuditFieldNames.RevokedBy,
            AuditFieldNames.OrderingAccountId,
        ]);

    /// <summary>Event 3001: revocation was refused for a certificate this ACME Server holds no Issuance Record of (ADR 0004).</summary>
    public static readonly AuditEventDefinition RevocationRefused = new(
        RevocationFamily + 1,
        nameof(RevocationRefused),
        AuditEventSeverity.Warning,
        "Refused",
        [
            AuditFieldNames.CertificateSerialNumber,
            AuditFieldNames.IssuerKeyIdentifier,
            AuditFieldNames.CertificateThumbprint,
            AuditFieldNames.RequesterKeyThumbprint,
            AuditFieldNames.Reason,
        ]);

    /// <summary>
    /// Event 3002: a revocation a client asked for failed at the Certification Authority, so the certificate is still valid.
    /// Carries the fields of <see cref="CertificateRevoked"/>, then the failure.
    /// </summary>
    public static readonly AuditEventDefinition CertificationAuthorityRevocationFailed = new(
        RevocationFamily + 2,
        nameof(CertificationAuthorityRevocationFailed),
        AuditEventSeverity.Error,
        "Failed",
        [
            AuditFieldNames.CertificateSerialNumber,
            AuditFieldNames.IssuerKeyIdentifier,
            AuditFieldNames.CertificateThumbprint,
            AuditFieldNames.OrderId,
            AuditFieldNames.ReasonCode,
            AuditFieldNames.Reason,
            AuditFieldNames.RevokedBy,
            AuditFieldNames.OrderingAccountId,
            AuditFieldNames.HResult,
            AuditFieldNames.ErrorMessage,
        ]);

    // Discovery and configuration.

    /// <summary>Event 4000: a Published Template became Servable. Also written for every Servable one at startup, as an inventory.</summary>
    public static readonly AuditEventDefinition PublishedTemplateServable = new(
        ConfigurationFamily + 0,
        nameof(PublishedTemplateServable),
        AuditEventSeverity.Informational,
        "Servable",
        [AuditFieldNames.TemplateRevision]);

    /// <summary>Event 4001: a Servable Published Template stopped being one, with the defect that stops it.</summary>
    public static readonly AuditEventDefinition PublishedTemplateNotServable = new(
        ConfigurationFamily + 1,
        nameof(PublishedTemplateNotServable),
        AuditEventSeverity.Warning,
        "NotServable",
        [AuditFieldNames.Reason]);

    /// <summary>Event 4002: a settings file changed and was reloaded.</summary>
    public static readonly AuditEventDefinition ConfigurationReloaded = new(
        ConfigurationFamily + 2,
        nameof(ConfigurationReloaded),
        AuditEventSeverity.Informational,
        "Reloaded",
        [AuditFieldNames.Changes]);

    /// <summary>
    /// Event 4003: a settings file changed and one section of it failed validation, so that
    /// section's previous values stay in force (ADR 0059). Error, because the administrator who
    /// made the edit has to make it again.
    /// </summary>
    public static readonly AuditEventDefinition ConfigurationReloadRejected = new(
        ConfigurationFamily + 3,
        nameof(ConfigurationReloadRejected),
        AuditEventSeverity.Error,
        "Rejected",
        [AuditFieldNames.Section, AuditFieldNames.Failures]);

    // Service and infrastructure.

    /// <summary>Event 5000: the ACME Server started.</summary>
    public static readonly AuditEventDefinition ServiceStarted = new(
        ServiceFamily + 0,
        nameof(ServiceStarted),
        AuditEventSeverity.Informational,
        "Started",
        [AuditFieldNames.Version, AuditFieldNames.Platform, AuditFieldNames.Configuration, AuditFieldNames.PublishedTemplateCount]);

    /// <summary>Event 5001: the ACME Server is stopping in an orderly way. A crash writes nothing.</summary>
    public static readonly AuditEventDefinition ServiceStopped = new(
        ServiceFamily + 1,
        nameof(ServiceStopped),
        AuditEventSeverity.Informational,
        "Stopped",
        []);

    /// <summary>Event 5002: the database passed the warning fraction of its size limit.</summary>
    public static readonly AuditEventDefinition DatabaseCapacityWarning = new(
        ServiceFamily + 2,
        nameof(DatabaseCapacityWarning),
        AuditEventSeverity.Warning,
        "Warning",
        [AuditFieldNames.UsedBytes, AuditFieldNames.LimitBytes, AuditFieldNames.Percentage]);

    /// <summary>Event 5003: the database reached its size limit, and what would grow it is refused (ADR 0021).</summary>
    public static readonly AuditEventDefinition DatabaseCapacityFull = new(
        ServiceFamily + 3,
        nameof(DatabaseCapacityFull),
        AuditEventSeverity.Error,
        "Full",
        [AuditFieldNames.UsedBytes, AuditFieldNames.LimitBytes, AuditFieldNames.Percentage]);

    /// <summary>Event 5004: an Audit Event could not be written and is lost; the operation it described went ahead.</summary>
    public static readonly AuditEventDefinition AuditWriteFailed = new(
        ServiceFamily + 4,
        nameof(AuditWriteFailed),
        AuditEventSeverity.Error,
        "Failed",
        [AuditFieldNames.FailedEventId, AuditFieldNames.FailedEventName, AuditFieldNames.Error]);

    /// <summary>
    /// Event 5005: a Certification Authority this ACME Server submits to became unreachable. Warning,
    /// since the remedy is on the Certification Authority or the network, not on this server.
    /// </summary>
    public static readonly AuditEventDefinition CertificationAuthorityUnreachable = new(
        ServiceFamily + 5,
        nameof(CertificationAuthorityUnreachable),
        AuditEventSeverity.Warning,
        "Unreachable",
        [AuditFieldNames.Reason]);

    /// <summary>Event 5006: a Certification Authority that was unreachable answered again.</summary>
    public static readonly AuditEventDefinition CertificationAuthorityReachable = new(
        ServiceFamily + 6,
        nameof(CertificationAuthorityReachable),
        AuditEventSeverity.Informational,
        "Reachable",
        [AuditFieldNames.UnreachableSince]);

    /// <summary>Event 5007: the administration interface revocation goes through became unusable on a Certification Authority.</summary>
    public static readonly AuditEventDefinition CertificationAuthorityAdministrationUnusable = new(
        ServiceFamily + 7,
        nameof(CertificationAuthorityAdministrationUnusable),
        AuditEventSeverity.Warning,
        "AdministrationUnusable",
        [AuditFieldNames.Reason]);

    /// <summary>Event 5008: the administration interface of a Certification Authority became usable again.</summary>
    public static readonly AuditEventDefinition CertificationAuthorityAdministrationUsable = new(
        ServiceFamily + 8,
        nameof(CertificationAuthorityAdministrationUsable),
        AuditEventSeverity.Informational,
        "AdministrationUsable",
        [AuditFieldNames.UnusableSince]);

    /// <summary>
    /// Event 5009: a Certification Authority answered the Administration Probe and refused the
    /// Enrollment Identity, which lacks the officer right revocation needs. Warning, as 5007 is, but
    /// the remedy is a permission on the Certification Authority, not the network.
    /// </summary>
    public static readonly AuditEventDefinition CertificationAuthorityAdministrationDenied = new(
        ServiceFamily + 9,
        nameof(CertificationAuthorityAdministrationDenied),
        AuditEventSeverity.Warning,
        "AdministrationDenied",
        [AuditFieldNames.Reason]);

    /// <summary>Event 5010: the database fell back below its size limit, and Order and Account creation are accepted again.</summary>
    public static readonly AuditEventDefinition DatabaseCapacityRestored = new(
        ServiceFamily + 10,
        nameof(DatabaseCapacityRestored),
        AuditEventSeverity.Informational,
        "Restored",
        [AuditFieldNames.UsedBytes, AuditFieldNames.LimitBytes, AuditFieldNames.Percentage, AuditFieldNames.FullSince]);

    /// <summary>
    /// Event 5011: the database could not be reached by the background cycle's measurement. Error,
    /// since nothing the ACME Server does works without it.
    /// </summary>
    public static readonly AuditEventDefinition DatabaseUnreachable = new(
        ServiceFamily + 11,
        nameof(DatabaseUnreachable),
        AuditEventSeverity.Error,
        "Unreachable",
        [AuditFieldNames.Reason]);

    /// <summary>Event 5012: the database answered the measurement again after 5011.</summary>
    public static readonly AuditEventDefinition DatabaseReachable = new(
        ServiceFamily + 12,
        nameof(DatabaseReachable),
        AuditEventSeverity.Informational,
        "Reachable",
        [AuditFieldNames.UnreachableSince]);

    /// <summary>Every event in the scheme, retired ones included, in identifier order.</summary>
    public static IReadOnlyList<AuditEventDefinition> All { get; } =
    [
        AccountCreated,
        AccountKeyRolledOver,
        AccountDeactivated,
        DormantAccountDeleted,
        CertificateIssued,
        IssuedCertificateVerificationFailed,
        CertificationAuthorityDenied,
        SubmissionOrphaned,
        AuthorizationFailed,
        DuplicateCertificateRefused,
        RequestHeldPending,
        CertificateRevoked,
        RevocationRefused,
        CertificationAuthorityRevocationFailed,
        PublishedTemplateServable,
        PublishedTemplateNotServable,
        ConfigurationReloaded,
        ConfigurationReloadRejected,
        ServiceStarted,
        ServiceStopped,
        DatabaseCapacityWarning,
        DatabaseCapacityFull,
        AuditWriteFailed,
        CertificationAuthorityUnreachable,
        CertificationAuthorityReachable,
        CertificationAuthorityAdministrationUnusable,
        CertificationAuthorityAdministrationUsable,
        CertificationAuthorityAdministrationDenied,
        DatabaseCapacityRestored,
        DatabaseUnreachable,
        DatabaseReachable,
    ];

    /// <summary>
    /// Identifiers that are no longer logged. Their meaning is kept in the documented table and
    /// the number is never given to another event. Empty so far.
    /// </summary>
    public static IReadOnlySet<int> Retired { get; } = new HashSet<int>();

    /// <summary>The family block an identifier belongs to, as the family's first identifier.</summary>
    public static int FamilyOf(int id) => id / FamilyBlockSize * FamilyBlockSize;

    // Factories. Each states the payload in domain terms so that an emission site cannot get
    // the field order wrong; the definitions above state it in the Event Log's.

    /// <summary>
    /// Builds <see cref="AccountCreated"/>.
    /// </summary>
    public static AuditEvent AccountCreatedEvent(
        AuditEnvelope envelope,
        string sourceAddress,
        string userAgent,
        string proxyAddress) =>
        AccountCreated.Create(envelope, sourceAddress, userAgent, proxyAddress);

    /// <summary>Builds <see cref="AccountKeyRolledOver"/>. The envelope carries the new key's thumbprint, <paramref name="previousThumbprint"/> the old one's.</summary>
    public static AuditEvent AccountKeyRolledOverEvent(AuditEnvelope envelope, string previousThumbprint) =>
        AccountKeyRolledOver.Create(envelope, previousThumbprint);

    /// <summary>Builds <see cref="AccountDeactivated"/>, counting the pending Authorizations deactivated with the Account.</summary>
    public static AuditEvent AccountDeactivatedEvent(AuditEnvelope envelope, int deactivatedAuthorizations) =>
        AccountDeactivated.Create(envelope, EventFieldValues.Number(deactivatedAuthorizations));

    /// <summary>Builds <see cref="DormantAccountDeleted"/>; the envelope names the Account by its identifier and thumbprint.</summary>
    public static AuditEvent DormantAccountDeletedEvent(AuditEnvelope envelope, DateTime createdAtUtc, DateTime lastSeenAtUtc) =>
        DormantAccountDeleted.Create(envelope, Timestamp(createdAtUtc), Timestamp(lastSeenAtUtc));

    /// <summary>
    /// Builds <see cref="CertificateIssued"/>. A certificate with no issuer key identifier gets an
    /// empty field, as does a submission that carried no Request Agent Signature and an Order that
    /// named no Predecessor Certificate. <paramref name="validation"/> is the challenge type that proved each name, as positions in the Identifiers field grouped by type (<see cref="Identifier.JoinPositions"/>); the <c>TmcAcmeValidations</c> request attribute carries the distinct types. Like every event that lists an Order's Identifiers, it also carries their count and <see cref="Identifier.SetHash"/>, which find the Issuance Record should the list be cut to fit the channel.
    /// </summary>
    public static AuditEvent CertificateIssuedEvent(
        AuditEnvelope envelope,
        string orderId,
        IReadOnlyCollection<Identifier> identifiers,
        string serialNumber,
        string? issuerKeyIdentifier,
        string certificateThumbprint,
        int requestId,
        int templateRevision,
        string csrHash,
        DateTime notAfterUtc,
        string sourceAddress,
        string userAgent,
        string proxyAddress,
        string? requestAgentCertificateThumbprint,
        string? predecessorSerialNumber,
        string? predecessorIssuerKeyIdentifier,
        string validation) =>
        CertificateIssued.Create(
            envelope,
            orderId,
            Describe(identifiers),
            serialNumber,
            issuerKeyIdentifier ?? string.Empty,
            certificateThumbprint,
            EventFieldValues.Number(requestId),
            EventFieldValues.Number(templateRevision),
            csrHash,
            Timestamp(notAfterUtc),
            sourceAddress,
            userAgent,
            requestAgentCertificateThumbprint ?? string.Empty,
            predecessorSerialNumber ?? string.Empty,
            predecessorIssuerKeyIdentifier ?? string.Empty,
            validation,
            proxyAddress,
            EventFieldValues.Number(identifiers.Count),
            Identifier.SetHash(identifiers));

    /// <summary>
    /// Builds <see cref="IssuedCertificateVerificationFailed"/>: <paramref name="mismatch"/> says how the
    /// certificate differs from the Order, <paramref name="revocationOutcome"/> whether revoking it worked, and
    /// <paramref name="revocationFailureReason"/> the HRESULT and message when it did not (empty otherwise).
    /// </summary>
    public static AuditEvent IssuedCertificateVerificationFailedEvent(
        AuditEnvelope envelope,
        string orderId,
        IReadOnlyCollection<Identifier> identifiers,
        string serialNumber,
        string? issuerKeyIdentifier,
        int requestId,
        string csrHash,
        string mismatch,
        string revocationOutcome,
        string revocationFailureReason) =>
        IssuedCertificateVerificationFailed.Create(
            envelope,
            orderId,
            Describe(identifiers),
            serialNumber,
            issuerKeyIdentifier ?? string.Empty,
            EventFieldValues.Number(requestId),
            csrHash,
            mismatch,
            revocationOutcome,
            revocationFailureReason,
            EventFieldValues.Number(identifiers.Count),
            Identifier.SetHash(identifiers));

    /// <summary>
    /// The disposition code a Certification Authority's denial carries (<c>CR_DISP_DENIED</c>), which
    /// <see cref="CertificationAuthorityDenied"/> records.
    /// </summary>
    public const int DeniedDispositionCode = 2;

    /// <summary>Builds <see cref="CertificationAuthorityDenied"/>, carrying the CA's disposition code and its own words.</summary>
    public static AuditEvent CertificationAuthorityDeniedEvent(
        AuditEnvelope envelope,
        string orderId,
        IReadOnlyCollection<Identifier> identifiers,
        int requestId,
        string csrHash,
        int dispositionCode,
        string dispositionMessage) =>
        CertificationAuthorityDenied.Create(
            envelope,
            orderId,
            Describe(identifiers),
            EventFieldValues.Number(requestId),
            csrHash,
            EventFieldValues.Number(dispositionCode),
            dispositionMessage,
            EventFieldValues.Number(identifiers.Count),
            Identifier.SetHash(identifiers));

    /// <summary>
    /// Builds <see cref="SubmissionOrphaned"/>. The CSR hash and the window from submission to detection
    /// are what an administrator finds the request at the Certification Authority by.
    /// </summary>
    public static AuditEvent SubmissionOrphanedEvent(
        AuditEnvelope envelope,
        string orderId,
        IReadOnlyCollection<Identifier> identifiers,
        string csrHash,
        string? serialNumber,
        DateTime submittedAtUtc,
        DateTime detectedAtUtc) =>
        SubmissionOrphaned.Create(
            envelope,
            orderId,
            Describe(identifiers),
            csrHash,
            serialNumber ?? string.Empty,
            Timestamp(submittedAtUtc),
            Timestamp(detectedAtUtc),
            EventFieldValues.Number(identifiers.Count),
            Identifier.SetHash(identifiers));

    /// <summary>
    /// Builds <see cref="RequestHeldPending"/>. The request identifier and the CSR hash are what an
    /// administrator finds the pending request at the Certification Authority by, to deny it.
    /// </summary>
    public static AuditEvent RequestHeldPendingEvent(
        AuditEnvelope envelope,
        string orderId,
        IReadOnlyCollection<Identifier> identifiers,
        int requestId,
        string csrHash,
        string dispositionMessage) =>
        RequestHeldPending.Create(
            envelope,
            orderId,
            Describe(identifiers),
            EventFieldValues.Number(requestId),
            csrHash,
            dispositionMessage,
            EventFieldValues.Number(identifiers.Count),
            Identifier.SetHash(identifiers));

    /// <summary>Builds <see cref="AuthorizationFailed"/> with the error the client was told.</summary>
    public static AuditEvent AuthorizationFailedEvent(
        AuditEnvelope envelope,
        string authorizationId,
        Identifier identifier,
        string challengeType,
        ChallengeError error) =>
        AuthorizationFailed.Create(
            envelope,
            authorizationId,
            Describe([identifier]),
            challengeType,
            error.Type,
            error.Detail);

    /// <summary>Builds <see cref="DuplicateCertificateRefused"/>, naming the Identifiers ordered and how long the client was told to wait.</summary>
    public static AuditEvent DuplicateCertificateRefusedEvent(
        AuditEnvelope envelope,
        IReadOnlyCollection<Identifier> identifiers,
        string sourceAddress,
        string userAgent,
        string proxyAddress,
        int retryAfterSeconds) =>
        DuplicateCertificateRefused.Create(
            envelope,
            Describe(identifiers),
            sourceAddress,
            userAgent,
            EventFieldValues.Number(retryAfterSeconds),
            proxyAddress,
            EventFieldValues.Number(identifiers.Count),
            Identifier.SetHash(identifiers));

    /// <summary>The reason is carried twice: as the RFC 5280 code a collector filters on, and by name.</summary>
    public static AuditEvent CertificateRevokedEvent(
        AuditEnvelope envelope,
        string serialNumber,
        string? issuerKeyIdentifier,
        string certificateThumbprint,
        string orderId,
        RevocationReason reason,
        string revokedBy,
        string orderingAccountId) =>
        CertificateRevoked.Create(
            envelope,
            serialNumber,
            issuerKeyIdentifier ?? string.Empty,
            certificateThumbprint,
            orderId,
            EventFieldValues.Number((int)reason),
            reason.ToString(),
            revokedBy,
            orderingAccountId);

    /// <summary>Builds <see cref="RevocationRefused"/>, naming the key that signed the refused request.</summary>
    public static AuditEvent RevocationRefusedEvent(
        AuditEnvelope envelope,
        string serialNumber,
        string? issuerKeyIdentifier,
        string certificateThumbprint,
        string requesterKeyThumbprint,
        string reason) =>
        RevocationRefused.Create(
            envelope,
            serialNumber,
            issuerKeyIdentifier ?? string.Empty,
            certificateThumbprint,
            requesterKeyThumbprint,
            reason);

    /// <summary>Builds <see cref="CertificationAuthorityRevocationFailed"/>; the HRESULT is formatted as <c>0x80070005</c>.</summary>
    public static AuditEvent CertificationAuthorityRevocationFailedEvent(
        AuditEnvelope envelope,
        string serialNumber,
        string? issuerKeyIdentifier,
        string certificateThumbprint,
        string orderId,
        RevocationReason reason,
        string revokedBy,
        string orderingAccountId,
        int hResult,
        string errorMessage) =>
        CertificationAuthorityRevocationFailed.Create(
            envelope,
            serialNumber,
            issuerKeyIdentifier ?? string.Empty,
            certificateThumbprint,
            orderId,
            EventFieldValues.Number((int)reason),
            reason.ToString(),
            revokedBy,
            orderingAccountId,
            EventFieldValues.HResult(hResult),
            errorMessage);

    /// <summary>Builds <see cref="PublishedTemplateServable"/>. The envelope names the Published Template.</summary>
    public static AuditEvent PublishedTemplateServableEvent(AuditEnvelope envelope, int templateRevision) =>
        PublishedTemplateServable.Create(envelope, EventFieldValues.Number(templateRevision));

    /// <summary>Builds <see cref="PublishedTemplateNotServable"/>. The envelope names the Published Template; the defect is the reason.</summary>
    public static AuditEvent PublishedTemplateNotServableEvent(AuditEnvelope envelope, ServabilityDefect defect) =>
        PublishedTemplateNotServable.Create(envelope, defect.ToString());

    /// <summary>Builds <see cref="ConfigurationReloaded"/> from the changed settings, secret values already redacted.</summary>
    public static AuditEvent ConfigurationReloadedEvent(AuditEnvelope envelope, string changes) =>
        ConfigurationReloaded.Create(envelope, changes);

    /// <summary>Builds <see cref="ConfigurationReloadRejected"/> from the section refused and the validators' reasons.</summary>
    public static AuditEvent ConfigurationReloadRejectedEvent(AuditEnvelope envelope, string section, string failures) =>
        ConfigurationReloadRejected.Create(envelope, section, failures);

    /// <summary>Builds <see cref="ServiceStarted"/>, with the configuration summarised on one line.</summary>
    public static AuditEvent ServiceStartedEvent(
        AuditEnvelope envelope,
        string version,
        string platform,
        string configuration,
        int publishedTemplateCount) =>
        ServiceStarted.Create(envelope, version, platform, configuration, EventFieldValues.Number(publishedTemplateCount));

    /// <summary>Builds <see cref="ServiceStopped"/>, which carries nothing beyond the envelope.</summary>
    public static AuditEvent ServiceStoppedEvent(AuditEnvelope envelope) => ServiceStopped.Create(envelope);

    /// <summary>Builds <see cref="DatabaseCapacityWarning"/>, the percentage to one decimal place.</summary>
    public static AuditEvent DatabaseCapacityWarningEvent(AuditEnvelope envelope, long usedBytes, long limitBytes, double percentage) =>
        DatabaseCapacityWarning.Create(envelope, EventFieldValues.Number(usedBytes), EventFieldValues.Number(limitBytes), EventFieldValues.Percentage(percentage));

    /// <summary>Builds <see cref="DatabaseCapacityFull"/>, the percentage to one decimal place.</summary>
    public static AuditEvent DatabaseCapacityFullEvent(AuditEnvelope envelope, long usedBytes, long limitBytes, double percentage) =>
        DatabaseCapacityFull.Create(envelope, EventFieldValues.Number(usedBytes), EventFieldValues.Number(limitBytes), EventFieldValues.Percentage(percentage));

    /// <summary>Builds <see cref="DatabaseCapacityRestored"/>, the percentage to one decimal place, naming when the database was first measured full.</summary>
    public static AuditEvent DatabaseCapacityRestoredEvent(
        AuditEnvelope envelope,
        long usedBytes,
        long limitBytes,
        double percentage,
        DateTime fullSinceUtc) =>
        DatabaseCapacityRestored.Create(envelope, EventFieldValues.Number(usedBytes), EventFieldValues.Number(limitBytes), EventFieldValues.Percentage(percentage), Timestamp(fullSinceUtc));

    /// <summary>Builds <see cref="AuditWriteFailed"/>, naming the lost event by its identifier and name.</summary>
    public static AuditEvent AuditWriteFailedEvent(AuditEnvelope envelope, AuditEvent failed, string error) =>
        AuditWriteFailed.Create(envelope, EventFieldValues.Number(failed.Id), failed.Name, error);

    /// <summary>Builds <see cref="DatabaseUnreachable"/> with what the database, or the way to it, said.</summary>
    public static AuditEvent DatabaseUnreachableEvent(AuditEnvelope envelope, string reason) =>
        DatabaseUnreachable.Create(envelope, reason);

    /// <summary>Builds <see cref="DatabaseReachable"/>, naming when the outage began.</summary>
    public static AuditEvent DatabaseReachableEvent(AuditEnvelope envelope, DateTimeOffset unreachableSince) =>
        DatabaseReachable.Create(envelope, Timestamp(unreachableSince.UtcDateTime));

    /// <summary>Builds <see cref="CertificationAuthorityUnreachable"/>; the envelope names the Certification Authority.</summary>
    public static AuditEvent CertificationAuthorityUnreachableEvent(AuditEnvelope envelope, string reason) =>
        CertificationAuthorityUnreachable.Create(envelope, reason);

    /// <summary>Builds <see cref="CertificationAuthorityReachable"/>, naming when the outage began.</summary>
    public static AuditEvent CertificationAuthorityReachableEvent(AuditEnvelope envelope, DateTimeOffset unreachableSince) =>
        CertificationAuthorityReachable.Create(envelope, Timestamp(unreachableSince.UtcDateTime));

    /// <summary>Builds <see cref="CertificationAuthorityAdministrationUnusable"/>; the envelope names the Certification Authority.</summary>
    public static AuditEvent CertificationAuthorityAdministrationUnusableEvent(AuditEnvelope envelope, string reason) =>
        CertificationAuthorityAdministrationUnusable.Create(envelope, reason);

    /// <summary>Builds <see cref="CertificationAuthorityAdministrationDenied"/>; the envelope names the Certification Authority.</summary>
    public static AuditEvent CertificationAuthorityAdministrationDeniedEvent(AuditEnvelope envelope, string reason) =>
        CertificationAuthorityAdministrationDenied.Create(envelope, reason);

    /// <summary>Builds <see cref="CertificationAuthorityAdministrationUsable"/>, naming when the failure began.</summary>
    public static AuditEvent CertificationAuthorityAdministrationUsableEvent(AuditEnvelope envelope, DateTimeOffset unusableSince) =>
        CertificationAuthorityAdministrationUsable.Create(envelope, Timestamp(unusableSince.UtcDateTime));

    /// <summary>
    /// Identifiers as one field: type-prefixed, sorted, space-separated. Never comma-separated,
    /// since Event Log exports are delimited files and a field must survive one intact.
    /// </summary>
    public static string Describe(IEnumerable<Identifier> identifiers) => Identifier.Join(identifiers);

    /// <summary>ISO 8601 in UTC, which is how every timestamp in both sinks reads: <see cref="EventFieldValues.Timestamp"/>.</summary>
    public static string Timestamp(DateTime utc) => EventFieldValues.Timestamp(utc);
}
