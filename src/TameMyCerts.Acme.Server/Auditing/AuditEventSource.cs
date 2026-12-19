using System.Diagnostics.Tracing;

namespace TameMyCerts.Acme.Server.Auditing;

/// <summary>
/// The schema of the provider's two channels: one method per Audit Event and per Admin Event, whose parameters are the event's fields,
/// in order, under the names collectors filter on and with the types they filter by (ADR 0023):
/// counts, identifiers and sizes as integers, the percentage as a double. The ACME Server never
/// instantiates it; events are written by <see cref="EtwAuditEventTransport"/> from the attributes
/// and signatures declared here (ADR 0027).
/// </summary>
/// <remarks>
/// <para>
/// This class is the channel's schema. The committed manifest is generated from it by
/// <c>build/Build-AuditChannel.ps1</c>, and a test fails when the two drift, so that a change to
/// the set of events is an installer change (the manifest must be re-registered) rather than a
/// silent one. Another test holds it to <see cref="Domain.Auditing.AuditEvents"/>, field by field.
/// </para>
/// <para>
/// Every event's identifier, version, level, channel, keyword and task are read from its <c>[Event]</c>
/// attribute by <see cref="AuditChannelSchema"/> and written as they are, so the manifest and the
/// descriptors cannot disagree. The runtime would set the bits of Session0 to Session3 on every
/// event it wrote itself and offers no way to stop it, which is why it does not write them: an
/// event carries its channel's bit and its family's, and nothing else. The instance exists for
/// the tests, which let the runtime write every event and hold its descriptors to ours; the manifest
/// format is requested explicitly because on the self-describing path the runtime numbers the
/// channel's keyword bit differently.
/// </para>
/// <para>
/// Every event names its family, the block of its identifier, as its keyword and as its task: for
/// an Audit Event its thousand, for an Admin Event its area, the hundred of 6000 to 6999.
/// </para>
/// <para>
/// The Audit Events go to the Operational channel; the Admin Events, declared after them, to the
/// Admin channel (ADR 0009). The order matters: the manifest builder gives the channels their
/// keyword bits in the order the events first name them (<see cref="AuditChannelSchema"/>).
/// </para>
/// <para>
/// Message templates use the runtime's <c>{n}</c> placeholders, which it turns into the
/// manifest's <c>%n</c>. The placeholders count fields from zero, envelope first: 0 correlation,
/// 1 Certification Authority, 2 Certificate Template, 3 its OID, 4 Account thumbprint, 5 AccountId, 6 outcome. Parameter
/// names are the field names, hence their casing.
/// </para>
/// </remarks>
[EventSource(Name = AuditChannel.ProviderName, Guid = AuditChannel.ProviderGuid)]
public sealed class AuditEventSource : EventSource
{
    /// <summary>The event families, one keyword each, which a subscription or a SIEM selects by (ADR 0027).</summary>
    public static class Keywords
    {
        /// <summary>Audit Events 1xxx: Account lifecycle.</summary>
        public const EventKeywords Account = (EventKeywords)0x1;

        /// <summary>Audit Events 2xxx: issuance.</summary>
        public const EventKeywords Issuance = (EventKeywords)0x2;

        /// <summary>Audit Events 3xxx: revocation.</summary>
        public const EventKeywords Revocation = (EventKeywords)0x4;

        /// <summary>Audit Events 4xxx: Published Template servability and configuration reload.</summary>
        public const EventKeywords Configuration = (EventKeywords)0x8;

        /// <summary>Audit Events 5xxx: service start and stop, database capacity, audit write failure.</summary>
        public const EventKeywords Service = (EventKeywords)0x10;

        /// <summary>Admin Events 60xx: Certification Authorities.</summary>
        public const EventKeywords CertificationAuthority = (EventKeywords)0x20;

        /// <summary>Admin Events 61xx: Active Directory and discovery.</summary>
        public const EventKeywords ActiveDirectory = (EventKeywords)0x40;

        /// <summary>Admin Events 62xx: the database.</summary>
        public const EventKeywords Database = (EventKeywords)0x80;

        /// <summary>Admin Events 63xx: configuration and startup.</summary>
        public const EventKeywords ConfigurationAndStartup = (EventKeywords)0x100;

        /// <summary>Admin Events 64xx: Validation.</summary>
        public const EventKeywords Validation = (EventKeywords)0x200;

        /// <summary>Admin Events 65xx: the ACME Server's own sinks and certificates.</summary>
        public const EventKeywords SinksAndCertificates = (EventKeywords)0x400;

        /// <summary>Admin Events 66xx: certificates and clients.</summary>
        public const EventKeywords CertificatesAndClients = (EventKeywords)0x800;
    }

    /// <summary>The event families, one Task each, which Event Viewer shows as the Task Category.</summary>
    public static class Tasks
    {
        /// <summary>Audit Events 1xxx.</summary>
        public const EventTask Account = (EventTask)1;

        /// <summary>Audit Events 2xxx.</summary>
        public const EventTask Issuance = (EventTask)2;

        /// <summary>Audit Events 3xxx.</summary>
        public const EventTask Revocation = (EventTask)3;

        /// <summary>Audit Events 4xxx.</summary>
        public const EventTask Configuration = (EventTask)4;

        /// <summary>Audit Events 5xxx.</summary>
        public const EventTask Service = (EventTask)5;

        /// <summary>Admin Events 60xx.</summary>
        public const EventTask CertificationAuthority = (EventTask)60;

        /// <summary>Admin Events 61xx.</summary>
        public const EventTask ActiveDirectory = (EventTask)61;

        /// <summary>Admin Events 62xx.</summary>
        public const EventTask Database = (EventTask)62;

        /// <summary>Admin Events 63xx.</summary>
        public const EventTask ConfigurationAndStartup = (EventTask)63;

        /// <summary>Admin Events 64xx.</summary>
        public const EventTask Validation = (EventTask)64;

        /// <summary>Admin Events 65xx.</summary>
        public const EventTask SinksAndCertificates = (EventTask)65;

        /// <summary>Admin Events 66xx.</summary>
        public const EventTask CertificatesAndClients = (EventTask)66;
    }

    /// <summary>
    /// Creates the provider in the manifest event format, for the tests (ADR 0027).
    /// </summary>
    public AuditEventSource()
        : base(EventSourceSettings.EtwManifestEventFormat)
    {
    }

    /// <summary>Audit Event 1000: an Account was created for a key.</summary>
    [Event(1000, Version = 2, Level = EventLevel.Informational, Channel = EventChannel.Operational,
        Keywords = Keywords.Account, Task = Tasks.Account,
        Message = "Account {5} was created for key {4} by {7} ({8}). Trusted Proxy {9}. Correlation {0}.")]
    public void AccountCreated(
        string CorrelationId, string CertificationAuthority, string CertificateTemplate, string CertificateTemplateOid, string AccountThumbprint, string AccountId, string Outcome,
        string SourceAddress, string UserAgent, string ProxyAddress) =>
        WriteEvent(1000, CorrelationId, CertificationAuthority, CertificateTemplate, CertificateTemplateOid, AccountThumbprint, AccountId, Outcome, SourceAddress, UserAgent, ProxyAddress);

    /// <summary>Audit Event 1001: an Account rolled its key over to a new one.</summary>
    [Event(1001, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Operational,
        Keywords = Keywords.Account, Task = Tasks.Account,
        Message = "Account {5} rolled its key over from {7} to {4}. Correlation {0}.")]
    public void AccountKeyRolledOver(
        string CorrelationId, string CertificationAuthority, string CertificateTemplate, string CertificateTemplateOid, string AccountThumbprint, string AccountId, string Outcome,
        string PreviousAccountThumbprint) =>
        WriteEvent(1001, CorrelationId, CertificationAuthority, CertificateTemplate, CertificateTemplateOid, AccountThumbprint, AccountId, Outcome, PreviousAccountThumbprint);

    /// <summary>Audit Event 1002: an Account was deactivated, with its pending Authorizations.</summary>
    [Event(1002, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Operational,
        Keywords = Keywords.Account, Task = Tasks.Account,
        Message = "Account {5} (key {4}) was deactivated; {7} pending Authorizations were deactivated with it. Correlation {0}.")]
    public void AccountDeactivated(
        string CorrelationId, string CertificationAuthority, string CertificateTemplate, string CertificateTemplateOid, string AccountThumbprint, string AccountId, string Outcome,
        int DeactivatedAuthorizations) =>
        WriteEvent(1002, CorrelationId, CertificationAuthority, CertificateTemplate, CertificateTemplateOid, AccountThumbprint, AccountId, Outcome, DeactivatedAuthorizations);

    /// <summary>Audit Event 1003: an Account was deleted for having been dormant.</summary>
    [Event(1003, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Operational,
        Keywords = Keywords.Account, Task = Tasks.Account,
        Message = "Account {5} (key {4}), registered {7} and last seen {8}, held no Issuance Record and no Order and was deleted as a Dormant Account. Its URL is not served again. Correlation {0}.")]
    public void DormantAccountDeleted(
        string CorrelationId, string CertificationAuthority, string CertificateTemplate, string CertificateTemplateOid, string AccountThumbprint, string AccountId, string Outcome,
        string CreatedAt, string LastSeenAt) =>
        WriteEvent(1003, CorrelationId, CertificationAuthority, CertificateTemplate, CertificateTemplateOid, AccountThumbprint, AccountId, Outcome, CreatedAt, LastSeenAt);

    /// <summary>Audit Event 2000: a certificate was issued.</summary>
    [Event(2000, Version = 2, Level = EventLevel.Informational, Channel = EventChannel.Operational,
        Keywords = Keywords.Issuance, Task = Tasks.Issuance,
        Message = "Certificate {9} was issued by Certification Authority {1} from Certificate Template {2} (Template Revision {13}) " +
            "for {8} ({23} names, set hash {24}) to Account key {4}, requested by {16} ({17}). Order {7}, request {12}, CSR hash {14}, issuer key identifier {10}, " +
            "thumbprint {11}, expires {15}, Request Agent Certificate {18}. Replaces certificate {19} of issuer key {20}. " +
            "Names proved by {21}. Trusted Proxy {22}. Correlation {0}.")]
    public void CertificateIssued(
        string CorrelationId, string CertificationAuthority, string CertificateTemplate, string CertificateTemplateOid, string AccountThumbprint, string AccountId, string Outcome,
        string OrderId, string Identifiers, string CertificateSerialNumber, string IssuerKeyIdentifier, string CertificateThumbprint,
        int RequestId, int TemplateRevision, string CsrHash, string NotAfter, string SourceAddress, string UserAgent,
        string RequestAgentCertificateThumbprint, string PredecessorCertificateSerialNumber,
        string PredecessorIssuerKeyIdentifier, string Validation, string ProxyAddress, int IdentifierCount, string IdentifierSetHash) =>
        WriteEvent(2000, CorrelationId, CertificationAuthority, CertificateTemplate, CertificateTemplateOid, AccountThumbprint, AccountId, Outcome, OrderId, Identifiers,
            CertificateSerialNumber, IssuerKeyIdentifier, CertificateThumbprint, RequestId, TemplateRevision, CsrHash, NotAfter, SourceAddress,
            UserAgent, RequestAgentCertificateThumbprint, PredecessorCertificateSerialNumber, PredecessorIssuerKeyIdentifier, Validation,
            ProxyAddress, IdentifierCount, IdentifierSetHash);

    /// <summary>
    /// Audit Event 2001: an issued certificate did not match its Order and was revoked, or
    /// could not be (ADR 0014).
    /// </summary>
    [Event(2001, Version = 1, Level = EventLevel.Error, Channel = EventChannel.Operational,
        Keywords = Keywords.Issuance, Task = Tasks.Issuance,
        Message = "Certificate {9} issued by Certification Authority {1} from Certificate Template {2} (request {11}) for Order {7} " +
            "does not match what was ordered: {13}. Revocation: {14}. Ordered {8} ({16} names, set hash {17}) by Account key {4}; issuer key identifier {10}, " +
            "CSR hash {12}. Revocation failure reason: {15}. This is a configuration fault at the Certification Authority. Correlation {0}.")]
    public void IssuedCertificateVerificationFailed(
        string CorrelationId, string CertificationAuthority, string CertificateTemplate, string CertificateTemplateOid, string AccountThumbprint, string AccountId, string Outcome,
        string OrderId, string Identifiers, string CertificateSerialNumber, string IssuerKeyIdentifier, int RequestId,
        string CsrHash, string Mismatch, string RevocationOutcome, string RevocationFailureReason, int IdentifierCount, string IdentifierSetHash) =>
        WriteEvent(2001, CorrelationId, CertificationAuthority, CertificateTemplate, CertificateTemplateOid, AccountThumbprint, AccountId, Outcome, OrderId, Identifiers,
            CertificateSerialNumber, IssuerKeyIdentifier, RequestId, CsrHash, Mismatch, RevocationOutcome, RevocationFailureReason, IdentifierCount, IdentifierSetHash);

    /// <summary>Audit Event 2002: the Certification Authority denied a request.</summary>
    [Event(2002, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Operational,
        Keywords = Keywords.Issuance, Task = Tasks.Issuance,
        Message = "Certification Authority {1} denied request {9} (disposition {11}) from Certificate Template {2} for {8} " +
            "({13} names, set hash {14}), Order {7} of Account key {4}: {12}. CSR hash {10}. Correlation {0}.")]
    public void CertificationAuthorityDenied(
        string CorrelationId, string CertificationAuthority, string CertificateTemplate, string CertificateTemplateOid, string AccountThumbprint, string AccountId, string Outcome,
        string OrderId, string Identifiers, int RequestId, string CsrHash, int DispositionCode, string DispositionMessage,
        int IdentifierCount, string IdentifierSetHash) =>
        WriteEvent(2002, CorrelationId, CertificationAuthority, CertificateTemplate, CertificateTemplateOid, AccountThumbprint, AccountId, Outcome, OrderId, Identifiers,
            RequestId, CsrHash, DispositionCode, DispositionMessage, IdentifierCount, IdentifierSetHash);

    /// <summary>
    /// Audit Event 2003: a request reached the Certification Authority and has no Issuance
    /// Record (ADR 0061).
    /// </summary>
    [Event(2003, Version = 1, Level = EventLevel.Error, Channel = EventChannel.Operational,
        Keywords = Keywords.Issuance, Task = Tasks.Issuance,
        Message = "A request submitted to Certification Authority {1} (Certificate Template {2}) at {11} for Order {7} ({8}; {13} names, set hash {14}) of " +
            "Account key {4} has no Issuance Record, detected {12}. It cannot be revoked through ACME: find it at the " +
            "Certification Authority by CSR hash {9} (serial number {10}, when known) and revoke it by hand. Correlation {0}.")]
    public void SubmissionOrphaned(
        string CorrelationId, string CertificationAuthority, string CertificateTemplate, string CertificateTemplateOid, string AccountThumbprint, string AccountId, string Outcome,
        string OrderId, string Identifiers, string CsrHash, string CertificateSerialNumber, string SubmittedAt, string DetectedAt,
        int IdentifierCount, string IdentifierSetHash) =>
        WriteEvent(2003, CorrelationId, CertificationAuthority, CertificateTemplate, CertificateTemplateOid, AccountThumbprint, AccountId, Outcome, OrderId, Identifiers,
            CsrHash, CertificateSerialNumber, SubmittedAt, DetectedAt, IdentifierCount, IdentifierSetHash);

    /// <summary>Audit Event 2004: an Authorization failed for good once its Challenge ran out of retries.</summary>
    [Event(2004, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Operational,
        Keywords = Keywords.Issuance, Task = Tasks.Issuance,
        Message = "Authorization {7} for {8} of Account key {4} failed for good after its {9} Challenge exhausted its retries: " +
            "{10} {11}. Correlation {0}.")]
    public void AuthorizationFailed(
        string CorrelationId, string CertificationAuthority, string CertificateTemplate, string CertificateTemplateOid, string AccountThumbprint, string AccountId, string Outcome,
        string AuthorizationId, string Identifier, string ChallengeType, string ErrorType, string ErrorDetail) =>
        WriteEvent(2004, CorrelationId, CertificationAuthority, CertificateTemplate, CertificateTemplateOid, AccountThumbprint, AccountId, Outcome, AuthorizationId,
            Identifier, ChallengeType, ErrorType, ErrorDetail);

    /// <summary>Audit Event 2005: a newOrder was refused by the duplicate certificate limit.</summary>
    [Event(2005, Version = 2, Level = EventLevel.Warning, Channel = EventChannel.Operational,
        Keywords = Keywords.Issuance, Task = Tasks.Issuance,
        Message = "An Order of Account {5} (key {4}) for {7} ({12} names, set hash {13}) was refused: certificates for exactly these Identifiers were already " +
            "issued as often as the duplicate certificate limit allows. Requested from {8} by {9}; the client was told to retry " +
            "after {10} seconds. Trusted Proxy {11}. Correlation {0}.")]
    public void DuplicateCertificateRefused(
        string CorrelationId, string CertificationAuthority, string CertificateTemplate, string CertificateTemplateOid, string AccountThumbprint, string AccountId, string Outcome,
        string Identifiers, string SourceAddress, string UserAgent, int RetryAfterSeconds, string ProxyAddress, int IdentifierCount, string IdentifierSetHash) =>
        WriteEvent(2005, CorrelationId, CertificationAuthority, CertificateTemplate, CertificateTemplateOid, AccountThumbprint, AccountId, Outcome, Identifiers,
            SourceAddress, UserAgent, RetryAfterSeconds, ProxyAddress, IdentifierCount, IdentifierSetHash);

    /// <summary>
    /// Audit Event 2006: the Certification Authority held a request for manager approval instead of
    /// issuing; the Order failed and the request stays pending there.
    /// </summary>
    [Event(2006, Version = 1, Level = EventLevel.Error, Channel = EventChannel.Operational,
        Keywords = Keywords.Issuance, Task = Tasks.Issuance,
        Message = "Certification Authority {1} held request {9} from Certificate Template {2} for manager approval instead of issuing " +
            "it: {11}. Order {7} for {8} ({12} names, set hash {13}) of Account key {4} failed, and the request remains pending " +
            "at the Certification Authority. Deny it there (certutil -deny {9}), since approving it would issue a certificate no " +
            "Issuance Record accounts for, which cannot be revoked through ACME. CSR hash {10}. Correlation {0}.")]
    public void RequestHeldPending(
        string CorrelationId, string CertificationAuthority, string CertificateTemplate, string CertificateTemplateOid, string AccountThumbprint, string AccountId, string Outcome,
        string OrderId, string Identifiers, int RequestId, string CsrHash, string DispositionMessage, int IdentifierCount, string IdentifierSetHash) =>
        WriteEvent(2006, CorrelationId, CertificationAuthority, CertificateTemplate, CertificateTemplateOid, AccountThumbprint, AccountId, Outcome, OrderId, Identifiers,
            RequestId, CsrHash, DispositionMessage, IdentifierCount, IdentifierSetHash);

    /// <summary>Audit Event 3000: a certificate was revoked.</summary>
    [Event(3000, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Operational,
        Keywords = Keywords.Revocation, Task = Tasks.Revocation,
        Message = "Certificate {7} (issuer key identifier {8}) issued by Certification Authority {1} from Certificate Template {2} " +
            "for Order {10} was revoked with reason {12} ({11}) by {13} (Account {5}, key {4}); the certificate was ordered by Account {14}. Thumbprint {9}. Relying parties learn " +
            "of it at the next CRL publication. Correlation {0}.")]
    public void CertificateRevoked(
        string CorrelationId, string CertificationAuthority, string CertificateTemplate, string CertificateTemplateOid, string AccountThumbprint, string AccountId, string Outcome,
        string CertificateSerialNumber, string IssuerKeyIdentifier, string CertificateThumbprint, string OrderId, int ReasonCode,
        string Reason, string RevokedBy, string OrderingAccountId) =>
        WriteEvent(3000, CorrelationId, CertificationAuthority, CertificateTemplate, CertificateTemplateOid, AccountThumbprint, AccountId, Outcome, CertificateSerialNumber,
            IssuerKeyIdentifier, CertificateThumbprint, OrderId, ReasonCode, Reason, RevokedBy, OrderingAccountId);

    /// <summary>
    /// Audit Event 3001: a revocation was refused because no Issuance Record holds the
    /// certificate (ADR 0004).
    /// </summary>
    [Event(3001, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Operational,
        Keywords = Keywords.Revocation, Task = Tasks.Revocation,
        Message = "Revocation of certificate {7} (issuer key identifier {8}, thumbprint {9}) was refused: {11}. Requested with " +
            "key {10} (Account key {4}). Correlation {0}.")]
    public void RevocationRefused(
        string CorrelationId, string CertificationAuthority, string CertificateTemplate, string CertificateTemplateOid, string AccountThumbprint, string AccountId, string Outcome,
        string CertificateSerialNumber, string IssuerKeyIdentifier, string CertificateThumbprint, string RequesterKeyThumbprint, string Reason) =>
        WriteEvent(3001, CorrelationId, CertificationAuthority, CertificateTemplate, CertificateTemplateOid, AccountThumbprint, AccountId, Outcome, CertificateSerialNumber,
            IssuerKeyIdentifier, CertificateThumbprint, RequesterKeyThumbprint, Reason);

    /// <summary>
    /// Audit Event 3002: a revocation a client asked for failed at the Certification Authority;
    /// the certificate is still valid.
    /// </summary>
    [Event(3002, Version = 1, Level = EventLevel.Error, Channel = EventChannel.Operational,
        Keywords = Keywords.Revocation, Task = Tasks.Revocation,
        Message = "Revocation of certificate {7} (issuer key identifier {8}) issued by Certification Authority {1} from Certificate Template {2} " +
            "for Order {10} failed at the Certification Authority: {16} ({15}). It was requested with reason {12} ({11}) by {13} (Account {5}, key {4}); " +
            "the certificate was ordered by Account {14}. The certificate is still valid; revoke it at the Certification Authority or ask the client " +
            "to try again. Thumbprint {9}. Correlation {0}.")]
    public void CertificationAuthorityRevocationFailed(
        string CorrelationId, string CertificationAuthority, string CertificateTemplate, string CertificateTemplateOid, string AccountThumbprint, string AccountId, string Outcome,
        string CertificateSerialNumber, string IssuerKeyIdentifier, string CertificateThumbprint, string OrderId, int ReasonCode,
        string Reason, string RevokedBy, string OrderingAccountId, string HResult, string ErrorMessage) =>
        WriteEvent(3002, CorrelationId, CertificationAuthority, CertificateTemplate, CertificateTemplateOid, AccountThumbprint, AccountId, Outcome, CertificateSerialNumber,
            IssuerKeyIdentifier, CertificateThumbprint, OrderId, ReasonCode, Reason, RevokedBy, OrderingAccountId, HResult, ErrorMessage);

    /// <summary>Audit Event 4000: a Published Template became Servable.</summary>
    [Event(4000, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Operational,
        Keywords = Keywords.Configuration, Task = Tasks.Configuration,
        Message = "Certificate Template {2} on Certification Authority {1} became Servable (Template Revision {7}): clients " +
            "can now obtain certificates from it. Correlation {0}.")]
    public void PublishedTemplateServable(
        string CorrelationId, string CertificationAuthority, string CertificateTemplate, string CertificateTemplateOid, string AccountThumbprint, string AccountId, string Outcome,
        int TemplateRevision) =>
        WriteEvent(4000, CorrelationId, CertificationAuthority, CertificateTemplate, CertificateTemplateOid, AccountThumbprint, AccountId, Outcome, TemplateRevision);

    /// <summary>Audit Event 4001: a Published Template ceased to be Servable.</summary>
    [Event(4001, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Operational,
        Keywords = Keywords.Configuration, Task = Tasks.Configuration,
        Message = "Certificate Template {2} on Certification Authority {1} ceased to be Servable: {7}. Clients can no " +
            "longer obtain certificates from it. Correlation {0}.")]
    public void PublishedTemplateNotServable(
        string CorrelationId, string CertificationAuthority, string CertificateTemplate, string CertificateTemplateOid, string AccountThumbprint, string AccountId, string Outcome,
        string Reason) =>
        WriteEvent(4001, CorrelationId, CertificationAuthority, CertificateTemplate, CertificateTemplateOid, AccountThumbprint, AccountId, Outcome, Reason);

    /// <summary>Audit Event 4002: the configuration was reloaded.</summary>
    [Event(4002, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Operational,
        Keywords = Keywords.Configuration, Task = Tasks.Configuration,
        Message = "The configuration was reloaded. Changes: {7}. Correlation {0}.")]
    public void ConfigurationReloaded(
        string CorrelationId, string CertificationAuthority, string CertificateTemplate, string CertificateTemplateOid, string AccountThumbprint, string AccountId, string Outcome,
        string Changes) =>
        WriteEvent(4002, CorrelationId, CertificationAuthority, CertificateTemplate, CertificateTemplateOid, AccountThumbprint, AccountId, Outcome, Changes);

    /// <summary>Audit Event 4003: a reloaded configuration section failed validation and its previous values stay in force.</summary>
    [Event(4003, Version = 1, Level = EventLevel.Error, Channel = EventChannel.Operational,
        Keywords = Keywords.Configuration, Task = Tasks.Configuration,
        Message = "The settings file changed, and section {7} was rejected, so its previous values stay in force until it " +
            "is corrected: {8} Correlation {0}.")]
    public void ConfigurationReloadRejected(
        string CorrelationId, string CertificationAuthority, string CertificateTemplate, string CertificateTemplateOid, string AccountThumbprint, string AccountId, string Outcome,
        string Section, string Failures) =>
        WriteEvent(4003, CorrelationId, CertificationAuthority, CertificateTemplate, CertificateTemplateOid, AccountThumbprint, AccountId, Outcome, Section, Failures);

    /// <summary>Audit Event 5000: the ACME Server started.</summary>
    [Event(5000, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Operational,
        Keywords = Keywords.Service, Task = Tasks.Service,
        Message = "The ACME Server {7} started on {8}, serving {10} Published Templates. Configuration: {9}. Correlation {0}.")]
    public void ServiceStarted(
        string CorrelationId, string CertificationAuthority, string CertificateTemplate, string CertificateTemplateOid, string AccountThumbprint, string AccountId, string Outcome,
        string Version, string Platform, string Configuration, int PublishedTemplateCount) =>
        WriteEvent(5000, CorrelationId, CertificationAuthority, CertificateTemplate, CertificateTemplateOid, AccountThumbprint, AccountId, Outcome, Version, Platform,
            Configuration, PublishedTemplateCount);

    /// <summary>Audit Event 5001: the ACME Server stopped.</summary>
    [Event(5001, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Operational,
        Keywords = Keywords.Service, Task = Tasks.Service,
        Message = "The ACME Server stopped. Correlation {0}.")]
    public void ServiceStopped(
        string CorrelationId, string CertificationAuthority, string CertificateTemplate, string CertificateTemplateOid, string AccountThumbprint, string AccountId, string Outcome) =>
        WriteEvent(5001, CorrelationId, CertificationAuthority, CertificateTemplate, CertificateTemplateOid, AccountThumbprint, AccountId, Outcome);

    /// <summary>Audit Event 5002: the database passed the warning threshold of its size limit (ADR 0021).</summary>
    [Event(5002, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Operational,
        Keywords = Keywords.Service, Task = Tasks.Service,
        Message = "The database is at {9}% of its size limit: {7} of {8} bytes in use. At the limit, Order and Account creation " +
            "will be refused. Correlation {0}.")]
    public void DatabaseCapacityWarning(
        string CorrelationId, string CertificationAuthority, string CertificateTemplate, string CertificateTemplateOid, string AccountThumbprint, string AccountId, string Outcome,
        long UsedBytes, long LimitBytes, double Percentage) =>
        WriteEvent(5002, CorrelationId, CertificationAuthority, CertificateTemplate, CertificateTemplateOid, AccountThumbprint, AccountId, Outcome, UsedBytes, LimitBytes, Percentage);

    /// <summary>
    /// Audit Event 5003: the database reached its size limit, and Order and Account creation are
    /// refused (ADR 0021).
    /// </summary>
    [Event(5003, Version = 1, Level = EventLevel.Error, Channel = EventChannel.Operational,
        Keywords = Keywords.Service, Task = Tasks.Service,
        Message = "The database has reached its size limit: {7} of {8} bytes in use ({9}%). Order and Account creation are " +
            "refused until the retention sweep or an administrator frees space; revocation, certificate retrieval and renewal information keep working. " +
            "Correlation {0}.")]
    public void DatabaseCapacityFull(
        string CorrelationId, string CertificationAuthority, string CertificateTemplate, string CertificateTemplateOid, string AccountThumbprint, string AccountId, string Outcome,
        long UsedBytes, long LimitBytes, double Percentage) =>
        WriteEvent(5003, CorrelationId, CertificationAuthority, CertificateTemplate, CertificateTemplateOid, AccountThumbprint, AccountId, Outcome, UsedBytes, LimitBytes, Percentage);

    /// <summary>Audit Event 5004: another Audit Event could not be written and is lost.</summary>
    [Event(5004, Version = 1, Level = EventLevel.Error, Channel = EventChannel.Operational,
        Keywords = Keywords.Service, Task = Tasks.Service,
        Message = "Audit Event {7} {8} could not be written and is lost: {9}. The operation it described completed. Correlation {0}.")]
    public void AuditWriteFailed(
        string CorrelationId, string CertificationAuthority, string CertificateTemplate, string CertificateTemplateOid, string AccountThumbprint, string AccountId, string Outcome,
        int FailedEventId, string FailedEventName, string Error) =>
        WriteEvent(5004, CorrelationId, CertificationAuthority, CertificateTemplate, CertificateTemplateOid, AccountThumbprint, AccountId, Outcome, FailedEventId, FailedEventName, Error);

    /// <summary>Audit Event 5005: a Certification Authority became unreachable.</summary>
    [Event(5005, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Operational,
        Keywords = Keywords.Service, Task = Tasks.Service,
        Message = "Certification Authority {1} could not be reached: {7}. A submission for a Certificate Template it publishes goes to " +
            "another Certification Authority publishing the same Certificate Template, or fails, until it is back. Correlation {0}.")]
    public void CertificationAuthorityUnreachable(
        string CorrelationId, string CertificationAuthority, string CertificateTemplate, string CertificateTemplateOid, string AccountThumbprint, string AccountId, string Outcome,
        string Reason) =>
        WriteEvent(5005, CorrelationId, CertificationAuthority, CertificateTemplate, CertificateTemplateOid, AccountThumbprint, AccountId, Outcome, Reason);

    /// <summary>Audit Event 5006: a Certification Authority that was unreachable answered again.</summary>
    [Event(5006, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Operational,
        Keywords = Keywords.Service, Task = Tasks.Service,
        Message = "Certification Authority {1} can be reached again; it had been unreachable since {7}. Correlation {0}.")]
    public void CertificationAuthorityReachable(
        string CorrelationId, string CertificationAuthority, string CertificateTemplate, string CertificateTemplateOid, string AccountThumbprint, string AccountId, string Outcome,
        string UnreachableSince) =>
        WriteEvent(5006, CorrelationId, CertificationAuthority, CertificateTemplate, CertificateTemplateOid, AccountThumbprint, AccountId, Outcome, UnreachableSince);

    /// <summary>Audit Event 5007: the administration interface of a Certification Authority became unusable.</summary>
    [Event(5007, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Operational,
        Keywords = Keywords.Service, Task = Tasks.Service,
        Message = "The administration interface of Certification Authority {1} could not be used: {7}. Revocation fails there until it " +
            "can; it goes over RPC on TCP port 445, which issuance does not use. Correlation {0}.")]
    public void CertificationAuthorityAdministrationUnusable(
        string CorrelationId, string CertificationAuthority, string CertificateTemplate, string CertificateTemplateOid, string AccountThumbprint, string AccountId, string Outcome,
        string Reason) =>
        WriteEvent(5007, CorrelationId, CertificationAuthority, CertificateTemplate, CertificateTemplateOid, AccountThumbprint, AccountId, Outcome, Reason);

    /// <summary>Audit Event 5008: the administration interface of a Certification Authority became usable again.</summary>
    [Event(5008, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Operational,
        Keywords = Keywords.Service, Task = Tasks.Service,
        Message = "The administration interface of Certification Authority {1} can be used again; it had been unusable since {7}. Correlation {0}.")]
    public void CertificationAuthorityAdministrationUsable(
        string CorrelationId, string CertificationAuthority, string CertificateTemplate, string CertificateTemplateOid, string AccountThumbprint, string AccountId, string Outcome,
        string UnusableSince) =>
        WriteEvent(5008, CorrelationId, CertificationAuthority, CertificateTemplate, CertificateTemplateOid, AccountThumbprint, AccountId, Outcome, UnusableSince);

    /// <summary>Audit Event 5009: a Certification Authority refused this ACME Server's identity its administration interface.</summary>
    [Event(5009, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Operational,
        Keywords = Keywords.Service, Task = Tasks.Service,
        Message = "Certification Authority {1} answered and refused this ACME Server's identity its administration interface: the " +
            "identity lacks 'Issue and Manage Certificates' there, so revocation fails until that right is granted on the " +
            "Certification Authority's Security tab (not 'Manage CA'). It said: {7} Correlation {0}.")]
    public void CertificationAuthorityAdministrationDenied(
        string CorrelationId, string CertificationAuthority, string CertificateTemplate, string CertificateTemplateOid, string AccountThumbprint, string AccountId, string Outcome,
        string Reason) =>
        WriteEvent(5009, CorrelationId, CertificationAuthority, CertificateTemplate, CertificateTemplateOid, AccountThumbprint, AccountId, Outcome, Reason);

    /// <summary>Audit Event 5010: the database fell back below its size limit (ADR 0021).</summary>
    [Event(5010, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Operational,
        Keywords = Keywords.Service, Task = Tasks.Service,
        Message = "The database is below its size limit again: {7} of {8} bytes in use ({9}%); it had been at the limit since {10}. " +
            "Order and Account creation are accepted again. Correlation {0}.")]
    public void DatabaseCapacityRestored(
        string CorrelationId, string CertificationAuthority, string CertificateTemplate, string CertificateTemplateOid, string AccountThumbprint, string AccountId, string Outcome,
        long UsedBytes, long LimitBytes, double Percentage, string FullSince) =>
        WriteEvent(5010, CorrelationId, CertificationAuthority, CertificateTemplate, CertificateTemplateOid, AccountThumbprint, AccountId, Outcome, UsedBytes, LimitBytes, Percentage, FullSince);

    /// <summary>Audit Event 5011: the database could not be reached by the background cycle's measurement.</summary>
    [Event(5011, Version = 1, Level = EventLevel.Error, Channel = EventChannel.Operational,
        Keywords = Keywords.Service, Task = Tasks.Service,
        Message = "The database could not be reached: {7}. Nothing the ACME Server does works without it, and the Readiness " +
            "Endpoint reports it unhealthy until it is back. Correlation {0}.")]
    public void DatabaseUnreachable(
        string CorrelationId, string CertificationAuthority, string CertificateTemplate, string CertificateTemplateOid, string AccountThumbprint, string AccountId, string Outcome,
        string Reason) =>
        WriteEvent(5011, CorrelationId, CertificationAuthority, CertificateTemplate, CertificateTemplateOid, AccountThumbprint, AccountId, Outcome, Reason);

    /// <summary>Audit Event 5012: the database answered the measurement again after 5011.</summary>
    [Event(5012, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Operational,
        Keywords = Keywords.Service, Task = Tasks.Service,
        Message = "The database can be reached again; it had been unreachable since {7}. Correlation {0}.")]
    public void DatabaseReachable(
        string CorrelationId, string CertificationAuthority, string CertificateTemplate, string CertificateTemplateOid, string AccountThumbprint, string AccountId, string Outcome,
        string UnreachableSince) =>
        WriteEvent(5012, CorrelationId, CertificationAuthority, CertificateTemplate, CertificateTemplateOid, AccountThumbprint, AccountId, Outcome, UnreachableSince);

    /// <summary>Admin Event 6001: a Certification Authority cannot be reached (Audit Event 5005).</summary>
    [Event(6001, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificationAuthority, Task = Tasks.CertificationAuthority,
        Message = "Certification Authority {4} cannot be reached, since {2}: {5}. Submissions for the Certificate " +
            "Templates it serves go to another Certification Authority serving them, or fail. Check the " +
            "Certification Authority's service and the network path from this host (DCOM, TCP 135 and the dynamic " +
            "RPC ports). See the User Guide, chapter \"Admin Events\", event 6001. Correlation {0}.")]
    public void CertificationAuthorityCannotBeReached(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string CertificationAuthority, string Reason) =>
        WriteEvent(6001, CorrelationId, SampleIds, Since, Condition, CertificationAuthority, Reason);

    /// <summary>Admin Event 6002: a Certification Authority can be reached again (Audit Event 5006).</summary>
    [Event(6002, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificationAuthority, Task = Tasks.CertificationAuthority,
        Message = "Certification Authority {4} can be reached again; it had been unreachable since {2}. See the User " +
            "Guide, chapter \"Admin Events\", event 6002. Correlation {0}.")]
    public void CertificationAuthorityCanBeReached(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string CertificationAuthority) =>
        WriteEvent(6002, CorrelationId, SampleIds, Since, Condition, CertificationAuthority);

    /// <summary>Admin Event 6003: every Certification Authority serving a Certificate Template is unreachable.</summary>
    [Event(6003, Version = 1, Level = EventLevel.Error, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificationAuthority, Task = Tasks.CertificationAuthority,
        Message = "No Certification Authority serving Certificate Template {4} can be reached, since {2}: {5}. No " +
            "certificate is issued from it until one can; finalization answers 503. Check those Certification " +
            "Authorities and the network path to them. See the User Guide, chapter \"Admin Events\", event 6003. " +
            "Correlation {0}.")]
    public void CertificateTemplateUnreachable(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string CertificateTemplate, string CertificationAuthorities) =>
        WriteEvent(6003, CorrelationId, SampleIds, Since, Condition, CertificateTemplate, CertificationAuthorities);

    /// <summary>Admin Event 6004: a Certificate Template has a reachable Certification Authority again.</summary>
    [Event(6004, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificationAuthority, Task = Tasks.CertificationAuthority,
        Message = "Certificate Template {4} has a Certification Authority that can be reached again, or is no longer " +
            "served; no Certification Authority serving it could be reached since {2}. See the User Guide, " +
            "chapter \"Admin Events\", event 6004. Correlation {0}.")]
    public void CertificateTemplateReachable(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string CertificateTemplate) =>
        WriteEvent(6004, CorrelationId, SampleIds, Since, Condition, CertificateTemplate);

    /// <summary>Admin Event 6005: the administration interface revocation goes through cannot be used (Audit Event 5007).</summary>
    [Event(6005, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificationAuthority, Task = Tasks.CertificationAuthority,
        Message = "Revocation at Certification Authority {4} fails, since {2}: its administration interface could not " +
            "be used: {5}. Revocation goes over RPC on named pipes, TCP port 445, which issuance does not use: " +
            "open it from this host to the Certification Authority, or turn revocation off. See the User Guide, " +
            "chapter \"Admin Events\", event 6005. Correlation {0}.")]
    public void RevocationPathBlocked(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string CertificationAuthority, string Reason) =>
        WriteEvent(6005, CorrelationId, SampleIds, Since, Condition, CertificationAuthority, Reason);

    /// <summary>Admin Event 6006: the Enrollment Identity lacks Issue and Manage Certificates (Audit Event 5009).</summary>
    [Event(6006, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificationAuthority, Task = Tasks.CertificationAuthority,
        Message = "Revocation at Certification Authority {4} fails, since {2}: it refused this ACME Server's identity " +
            "its administration interface: {5}. Grant the Enrollment Identity 'Issue and Manage Certificates' on " +
            "the Certification Authority's Security tab (not 'Manage CA'), or turn revocation off. See the User " +
            "Guide, chapter \"Admin Events\", event 6006. Correlation {0}.")]
    public void RevocationPermissionMissing(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string CertificationAuthority, string Reason) =>
        WriteEvent(6006, CorrelationId, SampleIds, Since, Condition, CertificationAuthority, Reason);

    /// <summary>Admin Event 6007: revocation at a Certification Authority works again (Audit Event 5008).</summary>
    [Event(6007, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificationAuthority, Task = Tasks.CertificationAuthority,
        Message = "Revocation at Certification Authority {4} works again, or is no longer probed; it had failed since " +
            "{2}. See the User Guide, chapter \"Admin Events\", event 6007. Correlation {0}.")]
    public void RevocationUsable(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string CertificationAuthority) =>
        WriteEvent(6007, CorrelationId, SampleIds, Since, Condition, CertificationAuthority);

    /// <summary>Admin Event 6008: a Certification Authority does not let the Enrollment Identity request certificates.</summary>
    [Event(6008, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificationAuthority, Task = Tasks.CertificationAuthority,
        Message = "Certification Authority {4} does not let this ACME Server request certificates, since {2}: {5}. None " +
            "of its Certificate Templates is served there. If it is not meant to be in maintenance, grant the " +
            "Enrollment Identity 'Request Certificates' on the Certification Authority's Security tab. See the " +
            "User Guide, chapter \"Admin Events\", event 6008. Correlation {0}.")]
    public void CertificationAuthorityRefusesRequests(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string CertificationAuthority, string Reason) =>
        WriteEvent(6008, CorrelationId, SampleIds, Since, Condition, CertificationAuthority, Reason);

    /// <summary>Admin Event 6009: a Certification Authority lets the Enrollment Identity request certificates again.</summary>
    [Event(6009, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificationAuthority, Task = Tasks.CertificationAuthority,
        Message = "Certification Authority {4} lets this ACME Server request certificates again, or is no longer " +
            "discovered; it had refused since {2}. See the User Guide, chapter \"Admin Events\", event 6009. " +
            "Correlation {0}.")]
    public void CertificationAuthorityAcceptsRequests(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string CertificationAuthority) =>
        WriteEvent(6009, CorrelationId, SampleIds, Since, Condition, CertificationAuthority);

    /// <summary>Admin Event 6010: a Certification Authority's own certificate shortens the certificates of a Certificate Template.</summary>
    [Event(6010, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificationAuthority, Task = Tasks.CertificationAuthority,
        Message = "The certificate of Certification Authority {4} expires at {6}, sooner than Certificate Template {5} " +
            "issues for plus its renewal period, since {2}. Certificates from it come out shorter than the " +
            "template says. Renew the Certification Authority's certificate. See the User Guide, chapter \"Admin " +
            "Events\", event 6010. Correlation {0}.")]
    public void CertificatesShortenedByCertificationAuthorityExpiry(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string CertificationAuthority, string CertificateTemplate, string ExpiresAt) =>
        WriteEvent(6010, CorrelationId, SampleIds, Since, Condition, CertificationAuthority, CertificateTemplate, ExpiresAt);

    /// <summary>Admin Event 6011: the condition of 6010 has ended.</summary>
    [Event(6011, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificationAuthority, Task = Tasks.CertificationAuthority,
        Message = "The certificate of Certification Authority {4} no longer shortens certificates from Certificate " +
            "Template {5}, or the template is no longer served there; it had since {2}. See the User Guide, " +
            "chapter \"Admin Events\", event 6011. Correlation {0}.")]
    public void CertificatesNoLongerShortened(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string CertificationAuthority, string CertificateTemplate) =>
        WriteEvent(6011, CorrelationId, SampleIds, Since, Condition, CertificationAuthority, CertificateTemplate);

    /// <summary>Admin Event 6012: a Certification Authority issuing to ACME clients is a root.</summary>
    [Event(6012, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificationAuthority, Task = Tasks.CertificationAuthority,
        Message = "Certification Authority {4} is a root issuing certificates directly, since {2}: a single-tier PKI, " +
            "which is supported, but discouraged. Its private key is online, and it cannot be revoked without " +
            "replacing the root every relying party trusts. Issue from a subordinate Certification Authority " +
            "under an offline root. See the User Guide, chapter \"Admin Events\", event 6012. " +
            "Correlation {0}.")]
    public void IssuingCertificationAuthorityIsRoot(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string CertificationAuthority) =>
        WriteEvent(6012, CorrelationId, SampleIds, Since, Condition, CertificationAuthority);

    /// <summary>Admin Event 6013: the condition of 6012 has ended.</summary>
    [Event(6013, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificationAuthority, Task = Tasks.CertificationAuthority,
        Message = "Certification Authority {4} is no longer a root issuing certificates directly, or is no longer " +
            "discovered; it was since {2}. See the User Guide, chapter \"Admin Events\", event 6013. Correlation " +
            "{0}.")]
    public void IssuingCertificationAuthorityNoLongerRoot(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string CertificationAuthority) =>
        WriteEvent(6013, CorrelationId, SampleIds, Since, Condition, CertificationAuthority);

    /// <summary>Admin Event 6014: two Certification Authorities share a sanitized name.</summary>
    [Event(6014, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificationAuthority, Task = Tasks.CertificationAuthority,
        Message = "AD CS enumerates Certification Authorities {5} under the one name {4}, since {2}, so no submission " +
            "is addressed by it, lest one be sent another's requests. Rename or remove one of them. See the User " +
            "Guide, chapter \"Admin Events\", event 6014. Correlation {0}.")]
    public void CertificationAuthorityNameShared(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string Name, string CertificationAuthorities) =>
        WriteEvent(6014, CorrelationId, SampleIds, Since, Condition, Name, CertificationAuthorities);

    /// <summary>Admin Event 6015: the condition of 6014 has ended.</summary>
    [Event(6015, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificationAuthority, Task = Tasks.CertificationAuthority,
        Message = "The name {4} is no longer shared by two Certification Authorities; it was since {2}. See the User " +
            "Guide, chapter \"Admin Events\", event 6015. Correlation {0}.")]
    public void CertificationAuthorityNameNoLongerShared(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string Name) =>
        WriteEvent(6015, CorrelationId, SampleIds, Since, Condition, Name);

    /// <summary>Admin Event 6016: a certificate must be revoked or found by hand.</summary>
    [Event(6016, Version = 1, Level = EventLevel.Error, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificationAuthority, Task = Tasks.CertificationAuthority,
        Message = "A certificate at Certification Authority {4} must be revoked or found by hand ({8}; the ACME Server's own " +
            "revocation: {9}), since {2}: serial number {5}, request {6}, Order {7}. Nothing in the ACME Server accounts " +
            "for it, so no client can revoke it. Run on a host with the AD CS tools: {10} See the User Guide, chapter " +
            "\"Admin Events\", event 6016. Correlation {0}.")]
    public void CertificateRequiresManualAction(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string CertificationAuthority, string CertificateSerialNumber, string RequestId, string OrderId, string Cause, string RevocationOutcome, string Command) =>
        WriteEvent(6016, CorrelationId, SampleIds, Since, Condition, CertificationAuthority, CertificateSerialNumber, RequestId, OrderId, Cause, RevocationOutcome, Command);

    /// <summary>Admin Event 6017: more certificates required action by hand than 6016 is written for.</summary>
    [Event(6017, Version = 1, Level = EventLevel.Error, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificationAuthority, Task = Tasks.CertificationAuthority,
        Message = "{5} more certificates at Certification Authority {4} must be revoked or found by hand between {2} " +
            "and {6}, beyond the 10 an hour written as event 6016. Audit Events 2001 and 2003 name each one. See " +
            "the User Guide, chapter \"Admin Events\", event 6017. Correlation {0}.")]
    public void CertificatesRequiringManualActionSuppressed(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string CertificationAuthority, int Count, string Until) =>
        WriteEvent(6017, CorrelationId, SampleIds, Since, Condition, CertificationAuthority, Count, Until);

    /// <summary>
    /// Admin Event 6060: a call to a Certification Authority has been in flight for more than five
    /// minutes (ADR 0009).
    /// </summary>
    [Event(6060, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificationAuthority, Task = Tasks.CertificationAuthority,
        Message = "Certification Authority {4} is not answering: {5} of the {6} calls this ACME Server has in flight to it have " +
            "waited more than 5 minutes for an answer, the oldest since {2}. A round trip takes seconds, so this Certification " +
            "Authority is hung, not busy. Each hung call holds one of the 4 places this ACME Server allows it, and with all 4 held " +
            "no certificate is issued, retrieved or revoked there. Check the Certification Authority's service (certsvc), its " +
            "policy and exit modules and its database, and restart the service if it does not recover. See the User Guide, " +
            "chapter \"Admin Events\", event 6060. Correlation {0}.")]
    public void CertificationAuthorityCallHung(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string CertificationAuthority, int HungCalls, int CallsInFlight) =>
        WriteEvent(6060, CorrelationId, SampleIds, Since, Condition, CertificationAuthority, HungCalls, CallsInFlight);

    /// <summary>Admin Event 6061: no call to the Certification Authority is hung any more; 6060 has cleared.</summary>
    [Event(6061, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificationAuthority, Task = Tasks.CertificationAuthority,
        Message = "Certification Authority {4} answers again: no call to it has waited more than 5 minutes, and {5} are in flight. " +
            "Calls had been hanging since {2} (Admin Event 6060). See the User Guide, chapter \"Admin Events\", event 6061. " +
            "Correlation {0}.")]
    public void CertificationAuthorityCallsAnswered(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string CertificationAuthority, int CallsInFlight) =>
        WriteEvent(6061, CorrelationId, SampleIds, Since, Condition, CertificationAuthority, CallsInFlight);

    /// <summary>
    /// Admin Event 6062: a Certification Authority denies requests from one Certificate Template with
    /// one disposition for many Accounts, or with a disposition no client can cause (ADR 0009).
    /// </summary>
    [Event(6062, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificationAuthority, Task = Tasks.CertificationAuthority,
        Message = "Certification Authority {4} is denying requests from Certificate Template {5} with disposition {6}: {8} denials " +
            "for {9} Accounts in the last hour, since {2}. Its latest words: {7}. Denials this broad, or with this disposition, " +
            "are the doing of the Certification Authority or the template, not of the clients. Read the Certification Authority's " +
            "Application log, where it writes event 53 with the reason for each denial, and check what changed on the template, " +
            "the Certification Authority or its policy module. Sample Orders: {1}; each denial is Audit Event 2002. See the User " +
            "Guide, chapter \"Admin Events\", event 6062. Correlation {0}.")]
    public void CertificationAuthorityDenyingRequests(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string CertificationAuthority, string CertificateTemplate, string HResult, string DispositionMessage, int Denials, int Accounts) =>
        WriteEvent(6062, CorrelationId, SampleIds, Since, Condition, CertificationAuthority, CertificateTemplate, HResult, DispositionMessage, Denials, Accounts);

    /// <summary>Admin Event 6063: the denials 6062 counted have subsided; it has cleared.</summary>
    [Event(6063, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificationAuthority, Task = Tasks.CertificationAuthority,
        Message = "Certification Authority {4} no longer denies requests from Certificate Template {5} with disposition {6} as " +
            "broadly: the last hour holds too few such denials. They had begun at {2} (Admin Event 6062). See the User Guide, " +
            "chapter \"Admin Events\", event 6063. Correlation {0}.")]
    public void CertificationAuthorityDenialsSubsided(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string CertificationAuthority, string CertificateTemplate, string HResult) =>
        WriteEvent(6063, CorrelationId, SampleIds, Since, Condition, CertificationAuthority, CertificateTemplate, HResult);

    /// <summary>Admin Event 6064: a Certification Authority held a request from a Servable template for manager approval.</summary>
    [Event(6064, Version = 1, Level = EventLevel.Error, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificationAuthority, Task = Tasks.CertificationAuthority,
        Message = "Certification Authority {4} held request {6} from Certificate Template {5} for manager approval instead of " +
            "issuing it ({7}: {8}), {9} times since {2}. The Orders failed. Clear \"CA certificate manager approval\" on the " +
            "template's Issuance Requirements tab, or set the policy module to issue automatically, and deny the pending requests " +
            "left behind: each is Audit Event 2006. Sample Orders: {1}. See the User Guide, chapter \"Admin Events\", event 6064. " +
            "Correlation {0}.")]
    public void CertificationAuthorityHeldRequestPending(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string CertificationAuthority, string CertificateTemplate, int RequestId, string HResult, string Detail, int Occurrences) =>
        WriteEvent(6064, CorrelationId, SampleIds, Since, Condition, CertificationAuthority, CertificateTemplate, RequestId, HResult, Detail, Occurrences);

    /// <summary>Admin Event 6065: a Certification Authority failed a request from a Servable template.</summary>
    [Event(6065, Version = 1, Level = EventLevel.Error, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificationAuthority, Task = Tasks.CertificationAuthority,
        Message = "Certification Authority {4} failed request {6} from Certificate Template {5} ({7}: {8}), {9} times since {2}. " +
            "The Orders failed. A failed request is an error inside the Certification Authority, its policy module or an exit " +
            "module, not a denial: read the Certification Authority's Application log for the request, and its Failed Requests " +
            "in the console. Sample Orders: {1}. See the User Guide, chapter \"Admin Events\", event 6065. Correlation {0}.")]
    public void CertificationAuthorityFailedRequest(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string CertificationAuthority, string CertificateTemplate, int RequestId, string HResult, string Detail, int Occurrences) =>
        WriteEvent(6065, CorrelationId, SampleIds, Since, Condition, CertificationAuthority, CertificateTemplate, RequestId, HResult, Detail, Occurrences);

    /// <summary>Admin Event 6066: a certificate a Certification Authority issued could not be read.</summary>
    [Event(6066, Version = 1, Level = EventLevel.Error, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificationAuthority, Task = Tasks.CertificationAuthority,
        Message = "The certificate Certification Authority {4} issued for request {6} from Certificate Template {5} could not be " +
            "read ({7}: {8}), {9} times since {2}. It exists there and was not delivered: look at it in the Certification " +
            "Authority's console, revoke it, and check the template and any policy or exit module that changes what is issued. " +
            "Sample Orders: {1}. See the User Guide, chapter \"Admin Events\", event 6066. Correlation {0}.")]
    public void CertificationAuthorityCertificateUnreadable(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string CertificationAuthority, string CertificateTemplate, int RequestId, string HResult, string Detail, int Occurrences) =>
        WriteEvent(6066, CorrelationId, SampleIds, Since, Condition, CertificationAuthority, CertificateTemplate, RequestId, HResult, Detail, Occurrences);

    /// <summary>
    /// Admin Event 6067: the certificate a Certification Authority holds under a request is not the
    /// one the Issuance Record says it issued.
    /// </summary>
    [Event(6067, Version = 1, Level = EventLevel.Error, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificationAuthority, Task = Tasks.CertificationAuthority,
        Message = "Certification Authority {4} holds another certificate under request {6} (Certificate Template {5}) than the one " +
            "this ACME Server issued: {8} This happened {9} times since {2}, and the certificate was not delivered. The request " +
            "identifier now names another request: the Certification Authority's database was restored or replaced, or another " +
            "Certification Authority answers to its name. Check which Certification Authority answers there and that its database " +
            "is the one that issued. Sample Orders: {1}. See the User Guide, chapter \"Admin Events\", event 6067. Correlation {0}.")]
    public void CertificationAuthorityHeldCertificateDiffers(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string CertificationAuthority, string CertificateTemplate, int RequestId, string HResult, string Detail, int Occurrences) =>
        WriteEvent(6067, CorrelationId, SampleIds, Since, Condition, CertificationAuthority, CertificateTemplate, RequestId, HResult, Detail, Occurrences);

    /// <summary>Admin Event 6068: a Certification Authority refused the Request Agent Signature on a submission.</summary>
    [Event(6068, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificationAuthority, Task = Tasks.CertificationAuthority,
        Message = "Certification Authority {4} refused the Request Agent Signature on request {6} from Certificate Template {5} " +
            "({7}), {9} times since {2}: {8} The ACME Server signs, not the client, so the template's Issuance Requirements or " +
            "the Request Agent Certificate need fixing, as that says. Sample Orders: {1}. See the User Guide, chapter " +
            "\"Admin Events\", event 6068. Correlation {0}.")]
    public void RequestAgentSignatureRefused(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string CertificationAuthority, string CertificateTemplate, int RequestId, string HResult, string Detail, int Occurrences) =>
        WriteEvent(6068, CorrelationId, SampleIds, Since, Condition, CertificationAuthority, CertificateTemplate, RequestId, HResult, Detail, Occurrences);

    /// <summary>
    /// Admin Event 6069: an answer 6064 to 6068 reported has cleared, 6064 and 6068 at the next certificate issued from
    /// the same Certification Authority and template, all of them once it has not come again for a day.
    /// </summary>
    [Event(6069, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificationAuthority, Task = Tasks.CertificationAuthority,
        Message = "The answer Admin Event {6} reported for Certification Authority {4} and Certificate Template {5} has cleared; " +
            "it happened {7} times since {2}. 6064 and 6068 clear once the Certification Authority issues a certificate from the " +
            "template again, the others once they have not come again for a day. Nothing is left to do unless it comes back. " +
            "See the User Guide, chapter \"Admin Events\", event 6069. Correlation {0}.")]
    public void CertificationAuthorityAnswerCleared(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string CertificationAuthority, string CertificateTemplate, int ClearedEventId, int Occurrences) =>
        WriteEvent(6069, CorrelationId, SampleIds, Since, Condition, CertificationAuthority, CertificateTemplate, ClearedEventId, Occurrences);

    /// <summary>Admin Event 6101: Active Directory cannot be read.</summary>
    [Event(6101, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.ActiveDirectory, Task = Tasks.ActiveDirectory,
        Message = "Active Directory cannot be read, since {2}: {4}. The view read at {5} is served. Check the domain " +
            "controllers and the Enrollment Identity's access to them. See the User Guide, chapter \"Admin " +
            "Events\", event 6101. Correlation {0}.")]
    public void ActiveDirectoryUnreadable(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string Reason, string LastRefreshedAt) =>
        WriteEvent(6101, CorrelationId, SampleIds, Since, Condition, Reason, LastRefreshedAt);

    /// <summary>Admin Event 6102: Active Directory has not been read for too long, or never.</summary>
    [Event(6102, Version = 1, Level = EventLevel.Error, Channel = EventChannel.Admin,
        Keywords = Keywords.ActiveDirectory, Task = Tasks.ActiveDirectory,
        Message = "Active Directory cannot be read, since {2}, for longer than the discovery staleness threshold, or no " +
            "view has ever been read ({5}): {4}. Changes to Certificate Templates and Certification Authorities " +
            "are not seen, and with no view nothing is served. Check the domain controllers and the Enrollment " +
            "Identity's access to them. See the User Guide, chapter \"Admin Events\", event 6102. Correlation " +
            "{0}.")]
    public void ActiveDirectoryUnreadableTooLong(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string Reason, string LastRefreshedAt) =>
        WriteEvent(6102, CorrelationId, SampleIds, Since, Condition, Reason, LastRefreshedAt);

    /// <summary>Admin Event 6103: Active Directory was read again.</summary>
    [Event(6103, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.ActiveDirectory, Task = Tasks.ActiveDirectory,
        Message = "Active Directory was read again; it could not be read since {2}. See the User Guide, chapter \"Admin " +
            "Events\", event 6103. Correlation {0}.")]
    public void ActiveDirectoryReadable(
        string CorrelationId, string SampleIds, string Since, string Condition) =>
        WriteEvent(6103, CorrelationId, SampleIds, Since, Condition);

    /// <summary>Admin Event 6104: the Enrollment Identity cannot be resolved.</summary>
    [Event(6104, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.ActiveDirectory, Task = Tasks.ActiveDirectory,
        Message = "The directory cannot say who this ACME Server is bound as, since {2}: {4}. The Enroll permission is " +
            "checked against the process token instead, so under the Application Pool Identity a template " +
            "granting Enroll to the machine account is not served. See the User Guide, chapter \"Admin Events\", " +
            "event 6104. Correlation {0}.")]
    public void EnrollmentIdentityUnresolved(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string Reason) =>
        WriteEvent(6104, CorrelationId, SampleIds, Since, Condition, Reason);

    /// <summary>Admin Event 6105: the Enrollment Identity is resolved again.</summary>
    [Event(6105, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.ActiveDirectory, Task = Tasks.ActiveDirectory,
        Message = "The directory says again who this ACME Server is bound as, which the Readiness Report names; it " +
            "could not since {2}. See the User Guide, chapter \"Admin Events\", event 6105. Correlation {0}.")]
    public void EnrollmentIdentityResolved(
        string CorrelationId, string SampleIds, string Since, string Condition) =>
        WriteEvent(6105, CorrelationId, SampleIds, Since, Condition);

    /// <summary>Admin Event 6106: no Certificate Template is Servable.</summary>
    [Event(6106, Version = 1, Level = EventLevel.Error, Channel = EventChannel.Admin,
        Keywords = Keywords.ActiveDirectory, Task = Tasks.ActiveDirectory,
        Message = "No Certificate Template is Servable, since {2}, so the ACME directory offers no profile and is " +
            "refused with 503. The Readiness Report names each template's defect under " +
            "discovery.certificateTemplates. See the User Guide, chapter \"Admin Events\", event 6106. " +
            "Correlation {0}.")]
    public void NoCertificateTemplateServable(
        string CorrelationId, string SampleIds, string Since, string Condition) =>
        WriteEvent(6106, CorrelationId, SampleIds, Since, Condition);

    /// <summary>Admin Event 6107: no default Certificate Template.</summary>
    [Event(6107, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.ActiveDirectory, Task = Tasks.ActiveDirectory,
        Message = "No Certificate Template is chosen for a request for Server Authentication, since {2}: every client " +
            "that names no profile is refused. Publish a template that offers exactly Server Authentication. See " +
            "the User Guide, chapter \"Admin Events\", event 6107. Correlation {0}.")]
    public void NoDefaultCertificateTemplate(
        string CorrelationId, string SampleIds, string Since, string Condition) =>
        WriteEvent(6107, CorrelationId, SampleIds, Since, Condition);

    /// <summary>Admin Event 6108: the default Certificate Template is ambiguous.</summary>
    [Event(6108, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.ActiveDirectory, Task = Tasks.ActiveDirectory,
        Message = "Certificate Templates {4} tie for a request for Server Authentication that names no profile, since " +
            "{2}, so such a request is refused. Name one on the other's Superseded Templates tab, or change the " +
            "usages or the key of one. See the User Guide, chapter \"Admin Events\", event 6108. Correlation {0}.")]
    public void DefaultCertificateTemplateAmbiguous(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string CertificateTemplates) =>
        WriteEvent(6108, CorrelationId, SampleIds, Since, Condition, CertificateTemplates);

    /// <summary>Admin Event 6109: a default Certificate Template is chosen again.</summary>
    [Event(6109, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.ActiveDirectory, Task = Tasks.ActiveDirectory,
        Message = "A Certificate Template is chosen again for a request for Server Authentication that names no " +
            "profile; none was since {2}. See the User Guide, chapter \"Admin Events\", event 6109. Correlation " +
            "{0}.")]
    public void DefaultCertificateTemplateSelected(
        string CorrelationId, string SampleIds, string Since, string Condition) =>
        WriteEvent(6109, CorrelationId, SampleIds, Since, Condition);

    /// <summary>Admin Event 6110: a Published Template stopped being Servable (Audit Event 4001).</summary>
    [Event(6110, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.ActiveDirectory, Task = Tasks.ActiveDirectory,
        Message = "Certificate Template {5} is no longer served by Certification Authority {4}, since {2}: {6}. Clients " +
            "using it there are refused. The Readiness Report says what to change. See the User Guide, chapter " +
            "\"Admin Events\", event 6110. Correlation {0}.")]
    public void PublishedTemplateNoLongerServable(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string CertificationAuthority, string CertificateTemplate, string Reason) =>
        WriteEvent(6110, CorrelationId, SampleIds, Since, Condition, CertificationAuthority, CertificateTemplate, Reason);

    /// <summary>Admin Event 6111: a Published Template is Servable again (Audit Event 4000).</summary>
    [Event(6111, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.ActiveDirectory, Task = Tasks.ActiveDirectory,
        Message = "Certificate Template {5} is served by Certification Authority {4} again, or no longer published " +
            "there; it was not served since {2}. See the User Guide, chapter \"Admin Events\", event 6111. " +
            "Correlation {0}.")]
    public void PublishedTemplateServableAgain(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string CertificationAuthority, string CertificateTemplate) =>
        WriteEvent(6111, CorrelationId, SampleIds, Since, Condition, CertificationAuthority, CertificateTemplate);

    /// <summary>Admin Event 6112: Certificate Templates tie for a request that names no profile.</summary>
    [Event(6112, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.ActiveDirectory, Task = Tasks.ActiveDirectory,
        Message = "A client that names no profile and asks for {4} with {5} is refused, since {2}: Certificate Templates " +
            "{6} tie for it. Name one on the other's Superseded Templates tab, or change the usages or the key of one " +
            "of them. See the User Guide, chapter \"Admin Events\", event 6112. Correlation {0}.")]
    public void TemplateSelectionAmbiguous(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string ExtendedKeyUsages, string Keys, string CertificateTemplates) =>
        WriteEvent(6112, CorrelationId, SampleIds, Since, Condition, ExtendedKeyUsages, Keys, CertificateTemplates);

    /// <summary>Admin Event 6113: the request of 6112 no longer ties.</summary>
    [Event(6113, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.ActiveDirectory, Task = Tasks.ActiveDirectory,
        Message = "Certificate Templates no longer tie for a client that names no profile and asks for {4} with {5}; " +
            "they did since {2}. Nothing is left to do. See the User Guide, chapter \"Admin Events\", event 6113. " +
            "Correlation {0}.")]
    public void TemplateSelectionResolved(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string ExtendedKeyUsages, string Keys) =>
        WriteEvent(6113, CorrelationId, SampleIds, Since, Condition, ExtendedKeyUsages, Keys);

    /// <summary>Admin Event 6114: a Certificate Template no longer accepts the keys of certificates issued from it.</summary>
    [Event(6114, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.ActiveDirectory, Task = Tasks.ActiveDirectory,
        Message = "Certificate Template {4} no longer accepts {5}, since {2}, and {6} unexpired certificates issued from " +
            "it to {7} Accounts hold such a key, sample Accounts {1}. A client that renews with its key, as one that " +
            "reuses its key does, is refused, and renewal information does not advise it to renew. Reconfigure those " +
            "clients for a key the template accepts, or restore the template's key settings and move the clients with a " +
            "successor. See the User Guide, chapter \"Admin Events\", event 6114. Correlation {0}.")]
    public void TemplateNoLongerAcceptsIssuedKeys(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string CertificateTemplate, string Keys, string CertificateCount, string Accounts) =>
        WriteEvent(6114, CorrelationId, SampleIds, Since, Condition, CertificateTemplate, Keys, CertificateCount, Accounts);

    /// <summary>Admin Event 6115: no unexpired certificate holds a key its template of 6114 refuses.</summary>
    [Event(6115, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.ActiveDirectory, Task = Tasks.ActiveDirectory,
        Message = "No unexpired certificate issued from Certificate Template {4} holds a key the template refuses any " +
            "longer; some did since {2}. Nothing is left to do. See the User Guide, chapter \"Admin Events\", event " +
            "6115. Correlation {0}.")]
    public void TemplateAcceptsIssuedKeys(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string CertificateTemplate) =>
        WriteEvent(6115, CorrelationId, SampleIds, Since, Condition, CertificateTemplate);

    /// <summary>Admin Event 6120: the discovery cycle has completed no probe round for longer than its threshold.</summary>
    [Event(6120, Version = 1, Level = EventLevel.Error, Channel = EventChannel.Admin,
        Keywords = Keywords.ActiveDirectory, Task = Tasks.ActiveDirectory,
        Message = "The discovery cycle has completed no probe round since {2}, longer than {4} seconds: something holds it, " +
            "so neither Active Directory nor the Certification Authorities are being read, and what this ACME Server serves " +
            "no longer follows them. Look for a hung domain controller or Certification Authority in the Diagnostic Log, " +
            "and recycle the application pool if nothing finishes. See the User Guide, chapter \"Admin Events\", event 6120. " +
            "Correlation {0}.")]
    public void DiscoveryCycleStalled(
        string CorrelationId, string SampleIds, string Since, string Condition,
        long ThresholdSeconds) =>
        WriteEvent(6120, CorrelationId, SampleIds, Since, Condition, ThresholdSeconds);

    /// <summary>Admin Event 6121: the discovery cycle has completed a probe round again.</summary>
    [Event(6121, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.ActiveDirectory, Task = Tasks.ActiveDirectory,
        Message = "The discovery cycle has completed a probe round again; it had completed none since {2}. Nothing is left " +
            "to do. See the User Guide, chapter \"Admin Events\", event 6121. Correlation {0}.")]
    public void DiscoveryCycleResumed(
        string CorrelationId, string SampleIds, string Since, string Condition) =>
        WriteEvent(6121, CorrelationId, SampleIds, Since, Condition);

    /// <summary>Admin Event 6201: the database cannot be reached (Audit Event 5011).</summary>
    [Event(6201, Version = 1, Level = EventLevel.Error, Channel = EventChannel.Admin,
        Keywords = Keywords.Database, Task = Tasks.Database,
        Message = "The database cannot be reached, since {2}: {4}. Nothing the ACME Server does works without it. Check " +
            "the SQL Server instance, the network path to it, and the identity's login. See the User Guide, " +
            "chapter \"Admin Events\", event 6201. Correlation {0}.")]
    public void DatabaseCannotBeReached(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string Reason) =>
        WriteEvent(6201, CorrelationId, SampleIds, Since, Condition, Reason);

    /// <summary>Admin Event 6202: the database can be reached again (Audit Event 5012).</summary>
    [Event(6202, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.Database, Task = Tasks.Database,
        Message = "The database can be reached again; it could not since {2}. See the User Guide, chapter \"Admin " +
            "Events\", event 6202. Correlation {0}.")]
    public void DatabaseCanBeReached(
        string CorrelationId, string SampleIds, string Since, string Condition) =>
        WriteEvent(6202, CorrelationId, SampleIds, Since, Condition);

    /// <summary>Admin Event 6203: the database is past the warning fraction (Audit Event 5002).</summary>
    [Event(6203, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.Database, Task = Tasks.Database,
        Message = "The database is at {6}% of its size limit, since {2}: {4} of {5} bytes in use. At the limit, Order " +
            "and Account creation are refused. Shorten retention or raise the limit. See the User Guide, chapter " +
            "\"Admin Events\", event 6203. Correlation {0}.")]
    public void DatabaseNearSizeLimit(
        string CorrelationId, string SampleIds, string Since, string Condition,
        long UsedBytes, long LimitBytes, double Percentage) =>
        WriteEvent(6203, CorrelationId, SampleIds, Since, Condition, UsedBytes, LimitBytes, Percentage);

    /// <summary>Admin Event 6204: the database is at its size limit (Audit Event 5003).</summary>
    [Event(6204, Version = 1, Level = EventLevel.Error, Channel = EventChannel.Admin,
        Keywords = Keywords.Database, Task = Tasks.Database,
        Message = "The database is at its size limit, since {2}: {4} of {5} bytes in use ({6}%). Order and Account " +
            "creation are refused. Free space or raise the limit. See the User Guide, chapter \"Admin Events\", " +
            "event 6204. Correlation {0}.")]
    public void DatabaseAtSizeLimit(
        string CorrelationId, string SampleIds, string Since, string Condition,
        long UsedBytes, long LimitBytes, double Percentage) =>
        WriteEvent(6204, CorrelationId, SampleIds, Since, Condition, UsedBytes, LimitBytes, Percentage);

    /// <summary>Admin Event 6205: the database is back below the warning fraction.</summary>
    [Event(6205, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.Database, Task = Tasks.Database,
        Message = "The database is below the warning fraction of its size limit again: {4} of {5} bytes in use ({6}%); " +
            "it was past it since {2}. See the User Guide, chapter \"Admin Events\", event 6205. Correlation {0}.")]
    public void DatabaseBelowSizeThreshold(
        string CorrelationId, string SampleIds, string Since, string Condition,
        long UsedBytes, long LimitBytes, double Percentage) =>
        WriteEvent(6205, CorrelationId, SampleIds, Since, Condition, UsedBytes, LimitBytes, Percentage);

    /// <summary>Admin Event 6206: the database has stayed busy for minutes.</summary>
    [Event(6206, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.Database, Task = Tasks.Database,
        Message = "The database has been busy since {2}: {4} requests, Validation attempts or background work units failed " +
            "on it, none a minute after the one before, and were answered 503 or retried. The last: {5}. Look for " +
            "blocking on the SQL Server instance, and size the connection pool and the instance for the load. See the " +
            "User Guide, chapter \"Admin Events\", event 6206. Correlation {0}.")]
    public void DatabaseBusy(
        string CorrelationId, string SampleIds, string Since, string Condition,
        int Occurrences, string Reason) =>
        WriteEvent(6206, CorrelationId, SampleIds, Since, Condition, Occurrences, Reason);

    /// <summary>Admin Event 6207: a minute has passed without a failure on a busy database.</summary>
    [Event(6207, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.Database, Task = Tasks.Database,
        Message = "The database is no longer busy: a minute has passed without a failure on it. It was busy since {2}, " +
            "and {4} failures were counted. See the User Guide, chapter \"Admin Events\", event 6207. Correlation {0}.")]
    public void DatabaseNoLongerBusy(
        string CorrelationId, string SampleIds, string Since, string Condition,
        int Occurrences) =>
        WriteEvent(6207, CorrelationId, SampleIds, Since, Condition, Occurrences);

    /// <summary>Admin Event 6301: a settings reload was rejected (Audit Event 4003).</summary>
    [Event(6301, Version = 1, Level = EventLevel.Error, Channel = EventChannel.Admin,
        Keywords = Keywords.ConfigurationAndStartup, Task = Tasks.ConfigurationAndStartup,
        Message = "An edit of the settings file was rejected for section {4}, since {2}, and its previous values are in " +
            "force: {5} The file still holds the rejected value, which refuses the next start: correct it now. " +
            "See the User Guide, chapter \"Admin Events\", event 6301. Correlation {0}.")]
    public void SettingsReloadRejected(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string Section, string Failures) =>
        WriteEvent(6301, CorrelationId, SampleIds, Since, Condition, Section, Failures);

    /// <summary>Admin Event 6302: a settings rejection no longer stands.</summary>
    [Event(6302, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.ConfigurationAndStartup, Task = Tasks.ConfigurationAndStartup,
        Message = "The rejection of section {4}, standing since {2}, no longer stands: the section was reloaded and " +
            "accepted, or rejected for another reason, which its own event names. See the User Guide, chapter " +
            "\"Admin Events\", event 6302. Correlation {0}.")]
    public void SettingsReloadRejectionEnded(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string Section) =>
        WriteEvent(6302, CorrelationId, SampleIds, Since, Condition, Section);

    /// <summary>Admin Event 6303: the ACME Server refused to start.</summary>
    [Event(6303, Version = 1, Level = EventLevel.Error, Channel = EventChannel.Admin,
        Keywords = Keywords.ConfigurationAndStartup, Task = Tasks.ConfigurationAndStartup,
        Message = "The ACME Server refused to start at {2} ({4}): {5} Correct the cause and start it again; the " +
            "Diagnostic Log has the details. See the User Guide, chapter \"Admin Events\", event 6303. " +
            "Correlation {0}.")]
    public void ServiceStartRefused(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string Cause, string Reason) =>
        WriteEvent(6303, CorrelationId, SampleIds, Since, Condition, Cause, Reason);

    /// <summary>
    /// Admin Event 6390: a request arrived over TLS 1.0 or 1.1, so the HTTPS binding accepted a
    /// legacy handshake (ADR 0075). Once per process start.
    /// </summary>
    [Event(6390, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.ConfigurationAndStartup, Task = Tasks.ConfigurationAndStartup,
        Message = "A request arrived over the legacy TLS protocol {4} at {2}, so this host's HTTPS binding accepts TLS 1.0 " +
            "or 1.1. The ACME Server refused the request, but the handshake should never have succeeded. On Windows Server " +
            "2022 and 2025, set Disable Legacy TLS on the HTTPS binding; on Windows Server 2019, turn TLS 1.0 and TLS 1.1 off " +
            "for the Server role in the host-wide Schannel protocol keys and restart the host. Written once per start of the " +
            "ACME Server. See the User Guide, chapter \"Admin Events\", event 6390, and chapter \"The security boundary\", section " +
            "\"The HTTPS binding and TLS\". Correlation {0}.")]
    public void LegacyTlsNegotiated(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string Protocol) =>
        WriteEvent(6390, CorrelationId, SampleIds, Since, Condition, Protocol);

    /// <summary>
    /// Admin Event 6391: every address of the Active Directory domain's name servers is excluded as
    /// a Query Target, so dns-01 fails for every zone they serve (ADR 0045).
    /// </summary>
    [Event(6391, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.ConfigurationAndStartup, Task = Tasks.ConfigurationAndStartup,
        Message = "The Query Targets exclude every address of the name servers of the domain {4}, since {2}: {6} ({5}). " +
            "With Active Directory-integrated DNS these are the domain controllers, the authoritative name servers of every " +
            "internal zone, so dns-01 fails for all of them. Remove the range that covers them from " +
            "Acme:Validation:DeniedQueryTargets, or add it to Acme:Validation:PermittedQueryTargets; keep a range meant to " +
            "keep Validation off these hosts in the Connection Target settings. See the User Guide, chapter " +
            "\"Admin Events\", event 6391. Correlation {0}.")]
    public void QueryTargetsExcludeDomainNameServers(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string DomainName, string NameServers, string Addresses) =>
        WriteEvent(6391, CorrelationId, SampleIds, Since, Condition, DomainName, NameServers, Addresses);

    /// <summary>Admin Event 6392: a name server of the domain of 6391 is a Query Target again.</summary>
    [Event(6392, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.ConfigurationAndStartup, Task = Tasks.ConfigurationAndStartup,
        Message = "The Query Targets include a name server of the domain {4} again; they had excluded all of them since {2}. " +
            "See the User Guide, chapter \"Admin Events\", event 6392. Correlation {0}.")]
    public void QueryTargetsIncludeDomainNameServers(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string DomainName) =>
        WriteEvent(6392, CorrelationId, SampleIds, Since, Condition, DomainName);

    /// <summary>
    /// Admin Event 6393: revocation is enabled and the AD CS administration library cannot be
    /// loaded on this host, so no certificate can be revoked (ADR 0015).
    /// </summary>
    [Event(6393, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.ConfigurationAndStartup, Task = Tasks.ConfigurationAndStartup,
        Message = "Revocation is enabled, but the AD CS administration library (certadm.dll, part of Windows Server) cannot " +
            "be loaded on this host, since {2}: {4} No certificate can be revoked: revokeCert is refused with " +
            "revocationUnavailable, and a certificate the ACME Server rejects itself is left for revocation by hand. Issuance " +
            "is not affected. Run the ACME Server on Windows Server, or set Acme:Revocation:Enabled to false. See the User " +
            "Guide, chapter \"Admin Events\", event 6393. Correlation {0}.")]
    public void AdministrationLibraryNotLoaded(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string Reason) =>
        WriteEvent(6393, CorrelationId, SampleIds, Since, Condition, Reason);

    /// <summary>Admin Event 6394: the condition of 6393 has ended, for the resolution it names.</summary>
    [Event(6394, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.ConfigurationAndStartup, Task = Tasks.ConfigurationAndStartup,
        Message = "The AD CS administration library, which could not be loaded since {2} while revocation was enabled " +
            "(Admin Event 6393), no longer stops revocation: {4}. Loaded means it loads now and certificates can be revoked; " +
            "RevocationDisabled, that Acme:Revocation:Enabled was set to false, so it is no longer needed. See the User Guide, " +
            "chapter \"Admin Events\", event 6394. Correlation {0}.")]
    public void AdministrationLibraryNotLoadedCleared(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string Resolution) =>
        WriteEvent(6394, CorrelationId, SampleIds, Since, Condition, Resolution);

    /// <summary>Admin Event 6420: Challenges have been due for longer than the Validation engine's threshold.</summary>
    [Event(6420, Version = 1, Level = EventLevel.Error, Channel = EventChannel.Admin,
        Keywords = Keywords.Validation, Task = Tasks.Validation,
        Message = "{4} Challenges have been due for an attempt for longer than {5} seconds, the oldest since {2}: the " +
            "Validation engine is not attempting them, so Orders are not becoming ready. Authorizations: {1}. Read the " +
            "Readiness Report's validation member and the Diagnostic Log; a backlog left while the ACME Server was stopped " +
            "clears once it is worked off. See the User Guide, chapter \"Admin Events\", event 6420. Correlation {0}.")]
    public void ValidationChallengesOverdue(
        string CorrelationId, string SampleIds, string Since, string Condition,
        int OverdueChallenges, long ThresholdSeconds) =>
        WriteEvent(6420, CorrelationId, SampleIds, Since, Condition, OverdueChallenges, ThresholdSeconds);

    /// <summary>Admin Event 6421: the Validation queue has not been readable for longer than the threshold.</summary>
    [Event(6421, Version = 1, Level = EventLevel.Error, Channel = EventChannel.Admin,
        Keywords = Keywords.Validation, Task = Tasks.Validation,
        Message = "The Validation queue could not be read since {2}, longer than {5} seconds, so no Challenge is being " +
            "attempted: {4} Check the database's reachability and the Diagnostic Log. See the User Guide, chapter " +
            "\"Admin Events\", event 6421. Correlation {0}.")]
    public void ValidationQueueUnreadable(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string Reason, long ThresholdSeconds) =>
        WriteEvent(6421, CorrelationId, SampleIds, Since, Condition, Reason, ThresholdSeconds);

    /// <summary>Admin Event 6422: the Validation engine attempts Challenges in time again.</summary>
    [Event(6422, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.Validation, Task = Tasks.Validation,
        Message = "The Validation engine attempts Challenges in time again; it had been stalled since {2}. Nothing is left " +
            "to do. See the User Guide, chapter \"Admin Events\", event 6422. Correlation {0}.")]
    public void ValidationResumed(
        string CorrelationId, string SampleIds, string Since, string Condition) =>
        WriteEvent(6422, CorrelationId, SampleIds, Since, Condition);

    /// <summary>Admin Event 6423: this host's own DNS resolvers have not answered the self-probe several times in a row.</summary>
    [Event(6423, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.Validation, Task = Tasks.Validation,
        Message = "This host's DNS resolvers have given no usable answer to a query for {4} on {5} probes in a row, " +
            "since {2}: {6} " +
            "Every dns-01 and dns-persist-01 Validation, and every http-01 and tls-alpn-01 Validation of a name, fails " +
            "until they do. Check the DNS servers this host is configured with and the path to them. See the User Guide, " +
            "chapter \"Admin Events\", event 6423. Correlation {0}.")]
    public void DnsResolversNotAnswering(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string DomainName, int ConsecutiveFailures, string Reason) =>
        WriteEvent(6423, CorrelationId, SampleIds, Since, Condition, DomainName, ConsecutiveFailures, Reason);

    /// <summary>Admin Event 6424: this host's own DNS resolvers answer the self-probe again.</summary>
    [Event(6424, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.Validation, Task = Tasks.Validation,
        Message = "This host's DNS resolvers answer a query for {4} again; they had not answered since {2}. Nothing is " +
            "left to do. See the User Guide, chapter \"Admin Events\", event 6424. Correlation {0}.")]
    public void DnsResolversAnswering(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string DomainName) =>
        WriteEvent(6424, CorrelationId, SampleIds, Since, Condition, DomainName);

    /// <summary>
    /// Admin Event 6440: connections to Connection Targets go unanswered or are refused across
    /// Accounts and networks, and hardly any are made (ADR 0009, the egress aggregator).
    /// </summary>
    [Event(6440, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.Validation, Task = Tasks.Validation,
        Message = "Validation cannot connect out from this ACME Server: since {2}, {6} of the {4} attempts in the last 15 minutes " +
            "to connect to a Connection Target on TCP port 80 or 443 went unanswered or were refused ({9}), for {7} Accounts " +
            "and to {8} networks, and only {5} connected. Failures this broad are rarely the clients' own. The possible causes " +
            "lie between this host and the clients' hosts: a firewall that drops or rejects the connections, on this host or " +
            "in the network, a route that is missing or wrong, or networks this host cannot reach. Check that this host may open " +
            "outbound connections to TCP ports 80 and 443 of any address: the host firewall, the network firewalls and the " +
            "routes. Validation never goes through a proxy, so a proxy that lets this host browse proves nothing. Sample " +
            "Authorizations: {1}. Each attempt is in the Diagnostic Log at Information, category TameMyCerts.Acme.Validation. " +
            "See the User Guide, chapter \"Admin Events\", event 6440. Correlation {0}.")]
    public void ValidationConnectionsFailing(
        string CorrelationId, string SampleIds, string Since, string Condition,
        int ConnectionAttempts, int ConnectedAttempts, int FailedAttempts, int Accounts, int Networks, string FailureClasses) =>
        WriteEvent(6440, CorrelationId, SampleIds, Since, Condition, ConnectionAttempts, ConnectedAttempts, FailedAttempts, Accounts, Networks, FailureClasses);

    /// <summary>Admin Event 6441: 6440 has cleared, for the resolution it names.</summary>
    [Event(6441, Version = 2, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.Validation, Task = Tasks.Validation,
        Message = "Validation's connections out from this ACME Server, failing since {2} (Admin Event 6440), have ended: {6}. " +
            "Recovered means {5} of the {4} attempts in the last 15 minutes to connect to a Connection Target connected; " +
            "NothingMeasured, that no Validation tried to connect to one for 15 minutes, so nothing shows whether connections " +
            "would be made now: if 6440 is raised again once Validation tries, the cause remains. " +
            "See the User Guide, chapter \"Admin Events\", event 6441. Correlation {0}.")]
    public void ValidationConnectionsRestored(
        string CorrelationId, string SampleIds, string Since, string Condition,
        int ConnectionAttempts, int ConnectedAttempts, string Resolution) =>
        WriteEvent(6441, CorrelationId, SampleIds, Since, Condition, ConnectionAttempts, ConnectedAttempts, Resolution);

    /// <summary>
    /// Admin Event 6442: queries to authoritative name servers go unanswered across Accounts and
    /// zones, and hardly any are answered (ADR 0009, the egress aggregator).
    /// </summary>
    [Event(6442, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.Validation, Task = Tasks.Validation,
        Message = "Validation cannot query authoritative name servers from this ACME Server: since {2}, {6} of the {4} " +
            "dns-01 and dns-persist-01 attempts in the last 15 minutes got no answer from any authoritative name server " +
            "they asked ({9}), for {7} Accounts and {8} zones, and only {5} were answered. These queries go to name " +
            "servers anywhere over TCP port 53, not to this host's own resolvers, which may well answer. Check that this " +
            "host may open outbound connections to TCP port 53 of any address: the host firewall, the network firewalls " +
            "and the routes. Validation never goes through a proxy. Sample Authorizations: {1}. Each attempt is in the " +
            "Diagnostic Log at Information, category TameMyCerts.Acme.Validation. See the User Guide, chapter " +
            "\"Admin Events\", event 6442. Correlation {0}.")]
    public void ValidationDnsQueriesFailing(
        string CorrelationId, string SampleIds, string Since, string Condition,
        int QueryAttempts, int AnsweredAttempts, int UnansweredAttempts, int Accounts, int Zones, string FailureClasses) =>
        WriteEvent(6442, CorrelationId, SampleIds, Since, Condition, QueryAttempts, AnsweredAttempts, UnansweredAttempts, Accounts, Zones, FailureClasses);

    /// <summary>Admin Event 6443: 6442 has cleared, for the resolution it names.</summary>
    [Event(6443, Version = 2, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.Validation, Task = Tasks.Validation,
        Message = "Validation's queries to authoritative name servers, going unanswered since {2} (Admin Event 6442), have " +
            "ended: {6}. Recovered means {5} of the {4} attempts in the last 15 minutes that asked one were answered; " +
            "NothingMeasured, that no Validation asked one for 15 minutes, so nothing shows whether they would answer now: " +
            "if 6442 is raised again once Validation asks, the cause remains. " +
            "See the User Guide, chapter \"Admin Events\", event 6443. Correlation {0}.")]
    public void ValidationDnsQueriesRestored(
        string CorrelationId, string SampleIds, string Since, string Condition,
        int QueryAttempts, int AnsweredAttempts, string Resolution) =>
        WriteEvent(6443, CorrelationId, SampleIds, Since, Condition, QueryAttempts, AnsweredAttempts, Resolution);

    /// <summary>
    /// Admin Event 6444: IPv6 connections fail where IPv4 ones to the same hosts are made, and none
    /// is made over IPv6 (ADR 0009, the egress aggregator).
    /// </summary>
    [Event(6444, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.Validation, Task = Tasks.Validation,
        Message = "Validation cannot connect out from this ACME Server over IPv6: since {2}, {4} attempts in the last 15 " +
            "minutes to {5} hosts with both IPv6 and IPv4 addresses, for {6} Accounts, connected over IPv4 only after their " +
            "IPv6 connection failed ({7}), and no connection over IPv6 was made. Each such attempt waits up to 10 seconds " +
            "for IPv6 first. Check this host's IPv6 egress: its IPv6 address and default route, and that the host firewall " +
            "and the network firewalls let outbound TCP ports 80 and 443 through over IPv6 as they do over IPv4. Validation " +
            "never goes through a proxy. Sample Authorizations: {1}. Each attempt is in the Diagnostic Log at Information, " +
            "category TameMyCerts.Acme.Validation. See the User Guide, chapter \"Admin Events\", event 6444. Correlation {0}.")]
    public void ValidationIpv6ConnectionsFailing(
        string CorrelationId, string SampleIds, string Since, string Condition,
        int FallbackAttempts, int Targets, int Accounts, string FailureClasses) =>
        WriteEvent(6444, CorrelationId, SampleIds, Since, Condition, FallbackAttempts, Targets, Accounts, FailureClasses);

    /// <summary>Admin Event 6445: 6444 has cleared, for the resolution it names.</summary>
    [Event(6445, Version = 2, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.Validation, Task = Tasks.Validation,
        Message = "Validation's IPv6 connections out from this ACME Server, failing since {2} (Admin Event 6444), have ended: " +
            "{5}. Recovered means {4} attempts in the last 15 minutes connected over IPv6; NothingMeasured, that no Validation " +
            "tried an IPv6 address for 15 minutes, so nothing shows whether IPv6 connections would be made now: if 6444 is " +
            "raised again once Validation tries one, the cause remains. " +
            "See the User Guide, chapter \"Admin Events\", event 6445. Correlation {0}.")]
    public void ValidationIpv6ConnectionsRestored(
        string CorrelationId, string SampleIds, string Since, string Condition,
        int Ipv6Connections, string Resolution) =>
        WriteEvent(6445, CorrelationId, SampleIds, Since, Condition, Ipv6Connections, Resolution);

    /// <summary>
    /// Admin Event 6500: the flood control held Admin Events back over its hourly cap, and this is
    /// the one event that counts them (ADR 0009).
    /// </summary>
    [Event(6500, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.SinksAndCertificates, Task = Tasks.SinksAndCertificates,
        Message = "{4} Admin Events were suppressed between {2} and {5}, because this ACME Server writes at most 60 Admin " +
            "Events an hour: {6}. The conditions they describe are not lost: one still active is written again once the " +
            "cap allows. Read the Readiness Report and the Diagnostic Log for the current state, and see the User Guide, " +
            "chapter \"Admin Events\", section \"Flood control\". Correlation {0}.")]
    public void AdminEventsSuppressed(
        string CorrelationId, string SampleIds, string Since, string Condition,
        int SuppressedEvents, string Until, string SuppressedEventIds) =>
        WriteEvent(6500, CorrelationId, SampleIds, Since, Condition, SuppressedEvents, Until, SuppressedEventIds);

    /// <summary>Admin Event 6501: Audit Events cannot be written (Audit Event 5004).</summary>
    [Event(6501, Version = 1, Level = EventLevel.Error, Channel = EventChannel.Admin,
        Keywords = Keywords.SinksAndCertificates, Task = Tasks.SinksAndCertificates,
        Message = "Audit Events cannot be written to the audit channel, since {2}, and are lost: {4}. Enable the " +
            "channel TameMyCerts-ACME/Operational, or repair the installation. See the User Guide, chapter " +
            "\"Admin Events\", event 6501. Correlation {0}.")]
    public void AuditEventsNotWritten(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string Reason) =>
        WriteEvent(6501, CorrelationId, SampleIds, Since, Condition, Reason);

    /// <summary>Admin Event 6502: Audit Events are written again.</summary>
    [Event(6502, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.SinksAndCertificates, Task = Tasks.SinksAndCertificates,
        Message = "Audit Events are written again; {4} writes failed since {2}, and the events they carried are lost. " +
            "See the User Guide, chapter \"Admin Events\", event 6502. Correlation {0}.")]
    public void AuditEventsWrittenAgain(
        string CorrelationId, string SampleIds, string Since, string Condition,
        long FailedWrites) =>
        WriteEvent(6502, CorrelationId, SampleIds, Since, Condition, FailedWrites);

    /// <summary>Admin Event 6503: the Diagnostic Log cannot be written.</summary>
    [Event(6503, Version = 1, Level = EventLevel.Error, Channel = EventChannel.Admin,
        Keywords = Keywords.SinksAndCertificates, Task = Tasks.SinksAndCertificates,
        Message = "The Diagnostic Log cannot be written, or its directory cannot be listed, since {2}: {4} Grant the " +
            "Enrollment Identity Modify and List folder contents on the directory. See the User Guide, chapter " +
            "\"Admin Events\", event 6503. Correlation {0}.")]
    public void DiagnosticLogNotWritten(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string Reason) =>
        WriteEvent(6503, CorrelationId, SampleIds, Since, Condition, Reason);

    /// <summary>Admin Event 6504: the Diagnostic Log is written again.</summary>
    [Event(6504, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.SinksAndCertificates, Task = Tasks.SinksAndCertificates,
        Message = "The Diagnostic Log is written again; it could not be since {2}. See the User Guide, chapter \"Admin " +
            "Events\", event 6504. Correlation {0}.")]
    public void DiagnosticLogWrittenAgain(
        string CorrelationId, string SampleIds, string Since, string Condition) =>
        WriteEvent(6504, CorrelationId, SampleIds, Since, Condition);

    /// <summary>Admin Event 6505: a work unit keeps failing.</summary>
    [Event(6505, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.SinksAndCertificates, Task = Tasks.SinksAndCertificates,
        Message = "The {5} work unit {4} has failed on {6} consecutive attempts, since {2}: {7}. The Diagnostic Log has " +
            "each failure with its exception. See the User Guide, chapter \"Admin Events\", event 6505. " +
            "Correlation {0}.")]
    public void WorkUnitFailing(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string WorkUnit, string Cycle, int ConsecutiveFailures, string Reason) =>
        WriteEvent(6505, CorrelationId, SampleIds, Since, Condition, WorkUnit, Cycle, ConsecutiveFailures, Reason);

    /// <summary>Admin Event 6506: a work unit succeeded again.</summary>
    [Event(6506, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.SinksAndCertificates, Task = Tasks.SinksAndCertificates,
        Message = "The {5} work unit {4} ran and succeeded; it had failed since {2}. See the User Guide, chapter " +
            "\"Admin Events\", event 6506. Correlation {0}.")]
    public void WorkUnitRecovered(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string WorkUnit, string Cycle) =>
        WriteEvent(6506, CorrelationId, SampleIds, Since, Condition, WorkUnit, Cycle);

    /// <summary>Admin Event 6520: a Request Agent Certificate in use nears its expiry.</summary>
    [Event(6520, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.SinksAndCertificates, Task = Tasks.SinksAndCertificates,
        Message = "Request Agent Certificate {4} expires at {5}, and it signs for {6}. Every Order for those Certificate " +
            "Templates fails once it has expired. Enroll its replacement and make sure this ACME Server's identity can " +
            "read the new private key. Inside the warning window since {2}. See the User Guide, chapter \"Admin Events\", " +
            "event 6520. Correlation {0}.")]
    public void RequestAgentCertificateExpiring(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string RequestAgentCertificateThumbprint, string NotAfter, string PublishedTemplates) =>
        WriteEvent(6520, CorrelationId, SampleIds, Since, Condition, RequestAgentCertificateThumbprint, NotAfter, PublishedTemplates);

    /// <summary>Admin Event 6521: a Request Agent Certificate that was in use has expired.</summary>
    [Event(6521, Version = 1, Level = EventLevel.Error, Channel = EventChannel.Admin,
        Keywords = Keywords.SinksAndCertificates, Task = Tasks.SinksAndCertificates,
        Message = "Request Agent Certificate {4} expired at {5} and no other certificate signs in its place for {6}: those " +
            "Certificate Templates are not served. Enroll a replacement and make sure this ACME Server's identity can read " +
            "its private key. Inside the warning window since {2}. See the User Guide, chapter \"Admin Events\", event 6521. " +
            "Correlation {0}.")]
    public void RequestAgentCertificateExpired(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string RequestAgentCertificateThumbprint, string NotAfter, string PublishedTemplates) =>
        WriteEvent(6521, CorrelationId, SampleIds, Since, Condition, RequestAgentCertificateThumbprint, NotAfter, PublishedTemplates);

    /// <summary>Admin Event 6522: the Request Agent Certificate near or past its expiry is no longer a concern.</summary>
    [Event(6522, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.SinksAndCertificates, Task = Tasks.SinksAndCertificates,
        Message = "Request Agent Certificate {4}, near or past its expiry since {2}, is no longer a concern: a replacement signs in its " +
            "place, no template requires its signature any more, or the warning window was shortened. Nothing is left " +
            "to do. See the User Guide, chapter " +
            "\"Admin Events\", event 6522. Correlation {0}.")]
    public void RequestAgentCertificateExpiryCleared(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string RequestAgentCertificateThumbprint) =>
        WriteEvent(6522, CorrelationId, SampleIds, Since, Condition, RequestAgentCertificateThumbprint);

    /// <summary>Admin Event 6523: a newer Request Agent Certificate is passed over because its private key cannot be read.</summary>
    [Event(6523, Version = 1, Level = EventLevel.Error, Channel = EventChannel.Admin,
        Keywords = Keywords.SinksAndCertificates, Task = Tasks.SinksAndCertificates,
        Message = "Request Agent Certificate {4} is newer than {5}, which still signs, and is passed over since {2} because " +
            "this ACME Server's identity cannot read its private key. An autoenrolled renewal rebuilds the key's permissions " +
            "from the Certificate Template: grant the identity Read on the key, or set the permissions on the template that " +
            "issues it, before {5} expires. See the User Guide, chapter \"Admin Events\", event 6523. Correlation {0}.")]
    public void RequestAgentCertificateKeyUnreadable(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string RequestAgentCertificateThumbprint, string InUseCertificateThumbprint) =>
        WriteEvent(6523, CorrelationId, SampleIds, Since, Condition, RequestAgentCertificateThumbprint, InUseCertificateThumbprint);

    /// <summary>Admin Event 6524: the newer Request Agent Certificate is no longer passed over.</summary>
    [Event(6524, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.SinksAndCertificates, Task = Tasks.SinksAndCertificates,
        Message = "Request Agent Certificate {4}, passed over since {2}, is no longer: its private key can be read, or it " +
            "is gone from the store. Nothing is left to do. See the User Guide, chapter \"Admin Events\", event 6524. " +
            "Correlation {0}.")]
    public void RequestAgentCertificateKeyReadable(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string RequestAgentCertificateThumbprint) =>
        WriteEvent(6524, CorrelationId, SampleIds, Since, Condition, RequestAgentCertificateThumbprint);

    /// <summary>Admin Event 6525: the machine's certificate store cannot be read while a template requires a signature.</summary>
    [Event(6525, Version = 1, Level = EventLevel.Error, Channel = EventChannel.Admin,
        Keywords = Keywords.SinksAndCertificates, Task = Tasks.SinksAndCertificates,
        Message = "The local machine's certificate store could not be read since {2}: {4} No Request Agent Certificate is " +
            "available, so the Certificate Templates that require an authorized signature are not served. Check the " +
            "store's permissions for this ACME Server's identity. See the User Guide, chapter \"Admin Events\", event 6525. " +
            "Correlation {0}.")]
    public void RequestAgentCertificateStoreUnreadable(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string Reason) =>
        WriteEvent(6525, CorrelationId, SampleIds, Since, Condition, Reason);

    /// <summary>Admin Event 6526: the machine's certificate store can be read again.</summary>
    [Event(6526, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.SinksAndCertificates, Task = Tasks.SinksAndCertificates,
        Message = "The local machine's certificate store can be read again, or no Certificate Template requires an " +
            "authorized signature any more; it could not be read since {2}. Nothing is left to do. See the User Guide, " +
            "chapter \"Admin Events\", event 6526. Correlation {0}.")]
    public void RequestAgentCertificateStoreReadable(
        string CorrelationId, string SampleIds, string Since, string Condition) =>
        WriteEvent(6526, CorrelationId, SampleIds, Since, Condition);

    /// <summary>Admin Event 6527: finalizing could not sign its request with the Request Agent Certificate.</summary>
    [Event(6527, Version = 1, Level = EventLevel.Error, Channel = EventChannel.Admin,
        Keywords = Keywords.SinksAndCertificates, Task = Tasks.SinksAndCertificates,
        Message = "Request Agent Certificate {4} could not sign a request since {2}: {5} Orders for the Certificate " +
            "Templates it signs for are not finalized until it can, or until discovery picks up a replacement. Check that " +
            "the certificate is still in the store and that this ACME Server's identity can use its private key. See the " +
            "User Guide, chapter \"Admin Events\", event 6527. Correlation {0}.")]
    public void RequestAgentSigningFailing(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string RequestAgentCertificateThumbprint, string Reason) =>
        WriteEvent(6527, CorrelationId, SampleIds, Since, Condition, RequestAgentCertificateThumbprint, Reason);

    /// <summary>Admin Event 6528: the Request Agent Certificate signs again, or discovery no longer selects it.</summary>
    [Event(6528, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.SinksAndCertificates, Task = Tasks.SinksAndCertificates,
        Message = "Request Agent Certificate {4} has signed a request again, or discovery no longer selects it for any " +
            "Certificate Template; it had failed to sign since {2}. Nothing is left " +
            "to do. See the User Guide, chapter \"Admin Events\", event 6528. Correlation {0}.")]
    public void RequestAgentSigningSucceeded(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string RequestAgentCertificateThumbprint) =>
        WriteEvent(6528, CorrelationId, SampleIds, Since, Condition, RequestAgentCertificateThumbprint);

    /// <summary>Admin Event 6529: the audit channel overwrites Audit Events younger than its minimum retention.</summary>
    [Event(6529, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.SinksAndCertificates, Task = Tasks.SinksAndCertificates,
        Message = "The audit channel is full at {4} of {5} bytes and reaches back only {6} seconds, less than the {7} it is " +
            "expected to, since {2}: it discards Audit Events before a collector may have read them. Enlarge it from an " +
            "elevated prompt with wevtutil sl TameMyCerts-ACME/Operational /ms: followed by the new size in bytes. See the " +
            "User Guide, chapter \"Admin Events\", event 6529, and chapter \"The audit channel\". Correlation {0}.")]
    public void AuditChannelWrapPressure(
        string CorrelationId, string SampleIds, string Since, string Condition,
        long UsedBytes, long MaximumBytes, long RetentionSeconds, long MinimumRetentionSeconds) =>
        WriteEvent(6529, CorrelationId, SampleIds, Since, Condition, UsedBytes, MaximumBytes, RetentionSeconds, MinimumRetentionSeconds);

    /// <summary>Admin Event 6530: the audit channel reaches back far enough again.</summary>
    [Event(6530, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.SinksAndCertificates, Task = Tasks.SinksAndCertificates,
        Message = "The audit channel reaches back as far as it is expected to again, or has room to spare; it had not since " +
            "{2}. Nothing is left to do. See the User Guide, chapter \"Admin Events\", event 6530. Correlation {0}.")]
    public void AuditChannelWrapPressureCleared(
        string CorrelationId, string SampleIds, string Since, string Condition) =>
        WriteEvent(6530, CorrelationId, SampleIds, Since, Condition);

    /// <summary>Admin Event 6531: the HTTPS certificate expires within 30 days.</summary>
    [Event(6531, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.SinksAndCertificates, Task = Tasks.SinksAndCertificates,
        Message = "The certificate the HTTPS binding presents for {4}, {5}, expires at {6}, within 30 days since {2}. Every " +
            "ACME client is refused once it has expired, and autoenrollment cannot renew an expired certificate. Check its " +
            "renewal and the binding. See the User Guide, chapter \"Admin Events\", event 6531. Correlation {0}.")]
    public void HttpsCertificateExpiring(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string HostName, string HttpsCertificateThumbprint, string NotAfter) =>
        WriteEvent(6531, CorrelationId, SampleIds, Since, Condition, HostName, HttpsCertificateThumbprint, NotAfter);

    /// <summary>Admin Event 6532: the certificate the HTTPS binding presents no longer expires within 30 days, so 6531 or 6533 is over.</summary>
    [Event(6532, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.SinksAndCertificates, Task = Tasks.SinksAndCertificates,
        Message = "The HTTPS binding for {4} presents certificate {5}, which expires at {6}, so the certificate within 30 days " +
            "of its expiry, or expired, since {2} is no longer reported: another certificate is bound, or the clock was " +
            "set back. If {5} expires within 30 days itself, event 6531 " +
            "names it; otherwise nothing is left to do. See the User Guide, chapter \"Admin Events\", event 6532. Correlation {0}.")]
    public void HttpsCertificateRenewed(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string HostName, string HttpsCertificateThumbprint, string NotAfter) =>
        WriteEvent(6532, CorrelationId, SampleIds, Since, Condition, HostName, HttpsCertificateThumbprint, NotAfter);

    /// <summary>Admin Event 6533: the HTTPS certificate has expired and is still bound.</summary>
    [Event(6533, Version = 1, Level = EventLevel.Error, Channel = EventChannel.Admin,
        Keywords = Keywords.SinksAndCertificates, Task = Tasks.SinksAndCertificates,
        Message = "The certificate the HTTPS binding presents for {4}, {5}, expired at {6}; it was within 30 days of its " +
            "expiry since {2}. Every ACME client is refused, and autoenrollment cannot renew an expired certificate. Enroll " +
            "a new certificate and bind it now. See the User Guide, chapter \"Admin Events\", event 6533. Correlation {0}.")]
    public void HttpsCertificateExpired(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string HostName, string HttpsCertificateThumbprint, string NotAfter) =>
        WriteEvent(6533, CorrelationId, SampleIds, Since, Condition, HostName, HttpsCertificateThumbprint, NotAfter);

    /// <summary>
    /// Admin Event 6590: a request or a Validation attempt failed with an exception nothing
    /// handled. Once a day per exception type, with a count.
    /// </summary>
    [Event(6590, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.SinksAndCertificates, Task = Tasks.SinksAndCertificates,
        Message = "The ACME Server failed with an exception nothing handled, {4}, in a {5}: {6} times since {2}. A request " +
            "was answered 500 serverInternal, or a Validation attempt failed, through no fault of the client. This is a " +
            "defect: report it with the correlation ID {0}, whose Diagnostic Log lines carry the exception. Written at " +
            "most once a day for each exception type, and cleared by event 6591 once a day passes without one. See the User " +
            "Guide, chapter \"Admin Events\", event 6590.")]
    public void UnhandledExceptionsThrown(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string ExceptionType, string Operation, int Occurrences) =>
        WriteEvent(6590, CorrelationId, SampleIds, Since, Condition, ExceptionType, Operation, Occurrences);

    /// <summary>Admin Event 6591: a day has passed without another exception of the type of 6590.</summary>
    [Event(6591, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.SinksAndCertificates, Task = Tasks.SinksAndCertificates,
        Message = "A day has passed without another exception nothing handled of type {4}, which event 6590 reported " +
            "since {2}; {5} more occurred after the last event 6590 was written. Nothing is left to do but report the " +
            "defect, if that is not done yet. See the User Guide, chapter \"Admin Events\", event 6591. Correlation {0}.")]
    public void UnhandledExceptionsSubsided(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string ExceptionType, int Occurrences) =>
        WriteEvent(6591, CorrelationId, SampleIds, Since, Condition, ExceptionType, Occurrences);

    /// <summary>Admin Event 6600: an Account failed its Authorization for the same Identifier as often in a row as the threshold.</summary>
    [Event(6600, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificatesAndClients, Task = Tasks.CertificatesAndClients,
        Message = "Account {4} has failed to prove control of {7} since {2}, {9} failure(s) in a row, the last time over {8}: {11} ({10}). " +
            "The ACME client behind it is not getting its certificate. Find its host by the Account key thumbprint {5} and the " +
            "address of its last request, {6}, and fix the client, or the name's DNS records, web server or firewall; the condition " +
            "clears with its next success. See the User Guide, chapter \"Admin Events\", section \"Clients that keep failing\". Correlation {0}.")]
    public void ValidationFailing(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string AccountId, string AccountThumbprint, string SourceAddress, string Identifier, string ChallengeType, int ConsecutiveFailures, string ErrorType, string ErrorDetail) =>
        WriteEvent(6600, CorrelationId, SampleIds, Since, Condition, AccountId, AccountThumbprint, SourceAddress, Identifier, ChallengeType, ConsecutiveFailures, ErrorType, ErrorDetail);

    /// <summary>Admin Event 6601: as 6600, the last time because the address policy refused the Validation Target.</summary>
    [Event(6601, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificatesAndClients, Task = Tasks.CertificatesAndClients,
        Message = "Account {4} has failed to prove control of {7} since {2}, {9} failure(s) in a row, the last time over {8} because this " +
            "ACME Server's address policy does not let Validation reach where the name leads: {11} Correct the name's DNS " +
            "records, or the Acme:Validation address lists if this ACME Server should validate against that address. The Account " +
            "key thumbprint is {5}, and its last request came from {6}; the condition clears with its next success. See the User Guide, chapter \"Admin Events\", section \"Clients that keep failing\". Correlation {0}.")]
    public void ValidationTargetRefused(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string AccountId, string AccountThumbprint, string SourceAddress, string Identifier, string ChallengeType, int ConsecutiveFailures, string ErrorType, string ErrorDetail) =>
        WriteEvent(6601, CorrelationId, SampleIds, Since, Condition, AccountId, AccountThumbprint, SourceAddress, Identifier, ChallengeType, ConsecutiveFailures, ErrorType, ErrorDetail);

    /// <summary>Admin Event 6602: a Certification Authority denied an Account for the same Certificate Template as often in a row as the threshold.</summary>
    [Event(6602, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificatesAndClients, Task = Tasks.CertificatesAndClients,
        Message = "Certification Authority {7} has denied the requests of Account {4} for Certificate Template {8} since {2}, " +
            "{9} denial(s) in a row; the last time it said: {10} The ACME client behind it is not getting its certificate. Read the reason in the " +
            "Certification Authority's Failed Requests and in its policy module, then fix the request or the template. The Account " +
            "key thumbprint is {5}, and its last request came from {6}; the condition clears with the next certificate issued to " +
            "the Account from that template. See the User Guide, chapter \"Admin Events\", section \"Clients that keep failing\". Correlation {0}.")]
    public void CertificationAuthorityDenying(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string AccountId, string AccountThumbprint, string SourceAddress, string CertificationAuthority, string CertificateTemplate, int ConsecutiveFailures, string Reason) =>
        WriteEvent(6602, CorrelationId, SampleIds, Since, Condition, AccountId, AccountThumbprint, SourceAddress, CertificationAuthority, CertificateTemplate, ConsecutiveFailures, Reason);

    /// <summary>Admin Event 6603: the condition of 6600, 6601 or 6602 ended, for the resolution it names.</summary>
    [Event(6603, Version = 2, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificatesAndClients, Task = Tasks.CertificatesAndClients,
        Message = "The failures of Account {4} for Identifier {5}, Certificate Template {6}, since {2} have ended: {7}. Succeeded means " +
            "the client succeeded again; NoLongerSeen, that it has not failed for 30 days, so check that its host was retired on purpose; " +
            "AccountDeactivated, that the client retired its Account. See the User Guide, chapter \"Admin Events\", section \"Clients that keep failing\". Correlation {0}.")]
    public void ClientFailureCleared(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string AccountId, string Identifier, string CertificateTemplate, string Resolution) =>
        WriteEvent(6603, CorrelationId, SampleIds, Since, Condition, AccountId, Identifier, CertificateTemplate, Resolution);

    /// <summary>Admin Event 6604: an Account has more conditions of 6600 to 6602 than are written singly.</summary>
    [Event(6604, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificatesAndClients, Task = Tasks.CertificatesAndClients,
        Message = "Account {4} has failures for {7} Identifiers and Certificate Templates, each in a row often enough to be a condition, " +
            "the first since {2}. Ten of them are written singly; this event stands for all of them. One Account failing for many names is " +
            "usually one ACME client misconfigured, or one whose host was retired: find it by the Account key thumbprint {5} and the " +
            "address of its last request, {6}, and fix or retire it. See the User Guide, chapter \"Admin Events\", section \"Clients that keep failing\". Correlation {0}.")]
    public void AccountFailuresPersist(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string AccountId, string AccountThumbprint, string SourceAddress, int Count) =>
        WriteEvent(6604, CorrelationId, SampleIds, Since, Condition, AccountId, AccountThumbprint, SourceAddress, Count);

    /// <summary>Admin Event 6605: the Account of 6604 is back to few enough conditions to write singly, for the resolution it names.</summary>
    [Event(6605, Version = 2, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificatesAndClients, Task = Tasks.CertificatesAndClients,
        Message = "Account {4} is down to {5} Identifiers and Certificate Templates failing in a row, few enough to be written singly; " +
            "the summary written since {2} has ended: {6}. See the User Guide, chapter \"Admin Events\", section \"Clients that keep failing\". Correlation {0}.")]
    public void AccountFailuresCleared(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string AccountId, int Count, string Resolution) =>
        WriteEvent(6605, CorrelationId, SampleIds, Since, Condition, AccountId, Count, Resolution);

    /// <summary>Admin Event 6606: a certificate is past its renewal and no later certificate covers all its Identifiers.</summary>
    [Event(6606, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificatesAndClients, Task = Tasks.CertificatesAndClients,
        Message = "Certificate {6} from Certification Authority {5}, ordered by Account {4}, was due for renewal at {2} and expires at " +
            "{7}, but no later certificate covers {8}. Later certificates that cover its other names: {9}. Check the ACME client on " +
            "the host that holds it. If the host or the name is retired on purpose, revoke the certificate with the reason " +
            "cessationOfOperation through its ACME client, which ends this condition. The full list is in the User Guide, chapter \"Admin Events\", section \"Certificates not renewed\". Correlation {0}.")]
    public void CertificateRenewalOverdue(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string AccountId, string CertificationAuthority, string CertificateSerialNumber, string NotAfter, string UnrenewedIdentifiers, string SuccessorSerialNumbers) =>
        WriteEvent(6606, CorrelationId, SampleIds, Since, Condition, AccountId, CertificationAuthority, CertificateSerialNumber, NotAfter, UnrenewedIdentifiers, SuccessorSerialNumbers);

    /// <summary>Admin Event 6607: the certificate of 6606 expires within seven days, still not renewed.</summary>
    [Event(6607, Version = 1, Level = EventLevel.Error, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificatesAndClients, Task = Tasks.CertificatesAndClients,
        Message = "Certificate {6} from Certification Authority {5}, ordered by Account {4}, expires at {7}, within seven days, and has " +
            "still not been renewed: no later certificate covers {8}, and it was due for renewal at {2}. Later certificates that " +
            "cover its other names: {9}. Renew it on the host that holds it now, or, if the host or the name is retired on purpose, " +
            "revoke it with the reason cessationOfOperation through its ACME client. The full list is in the User Guide, chapter \"Admin Events\", section \"Certificates not renewed\". Correlation {0}.")]
    public void CertificateExpiringUnrenewed(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string AccountId, string CertificationAuthority, string CertificateSerialNumber, string NotAfter, string UnrenewedIdentifiers, string SuccessorSerialNumbers) =>
        WriteEvent(6607, CorrelationId, SampleIds, Since, Condition, AccountId, CertificationAuthority, CertificateSerialNumber, NotAfter, UnrenewedIdentifiers, SuccessorSerialNumbers);

    /// <summary>Admin Event 6608: a certificate expired and no later certificate covers all its Identifiers.</summary>
    [Event(6608, Version = 1, Level = EventLevel.Error, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificatesAndClients, Task = Tasks.CertificatesAndClients,
        Message = "Certificate {6} from Certification Authority {5}, ordered by Account {4}, expired at {7} without a later certificate " +
            "covering {8}; it had been due for renewal since {2}. Later certificates that cover its other names: {9}. A service " +
            "that still presents it is failing now: issue it a new certificate. Nothing more is written about this certificate. The full list is in the User Guide, chapter \"Admin Events\", section \"Certificates not renewed\". Correlation {0}.")]
    public void CertificateExpiredUnrenewed(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string AccountId, string CertificationAuthority, string CertificateSerialNumber, string NotAfter, string UnrenewedIdentifiers, string SuccessorSerialNumbers) =>
        WriteEvent(6608, CorrelationId, SampleIds, Since, Condition, AccountId, CertificationAuthority, CertificateSerialNumber, NotAfter, UnrenewedIdentifiers, SuccessorSerialNumbers);

    /// <summary>Admin Event 6609: the certificate of 6606 or 6607 was renewed or revoked.</summary>
    [Event(6609, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificatesAndClients, Task = Tasks.CertificatesAndClients,
        Message = "Certificate {6} from Certification Authority {5}, ordered by Account {4} and overdue for renewal since {2}, is settled: " +
            "{8}. Renewed in: {9}. Revocation reason: {10}. Nothing is left to do. The full list is in the User Guide, chapter \"Admin Events\", section \"Certificates not renewed\". Correlation {0}.")]
    public void CertificateRenewalResolved(
        string CorrelationId, string SampleIds, string Since, string Condition,
        string AccountId, string CertificationAuthority, string CertificateSerialNumber, string NotAfter, string Resolution, string SuccessorSerialNumbers, string Reason) =>
        WriteEvent(6609, CorrelationId, SampleIds, Since, Condition, AccountId, CertificationAuthority, CertificateSerialNumber, NotAfter, Resolution, SuccessorSerialNumbers, Reason);

    /// <summary>Admin Event 6610: more certificates became overdue in one evaluation than its 20 single events had room for, in place of 6606.</summary>
    [Event(6610, Version = 1, Level = EventLevel.Warning, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificatesAndClients, Task = Tasks.CertificatesAndClients,
        Message = "{4} certificates this ACME Server issued became overdue for renewal in one evaluation, the first due since {2}. Up " +
            "to 20 that expire first: {5}. So many at once usually share one cause, such as an ACME client update or a group of hosts " +
            "retired without revoking their certificates. The full list is in the User Guide, chapter \"Admin Events\", section \"Certificates not renewed\". Correlation {0}.")]
    public void CertificatesRenewalOverdue(
        string CorrelationId, string SampleIds, string Since, string Condition,
        int Count, string Certificates) =>
        WriteEvent(6610, CorrelationId, SampleIds, Since, Condition, Count, Certificates);

    /// <summary>Admin Event 6611: as 6610, in place of 6607.</summary>
    [Event(6611, Version = 1, Level = EventLevel.Error, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificatesAndClients, Task = Tasks.CertificatesAndClients,
        Message = "{4} certificates this ACME Server issued expire within seven days and have still not been renewed, the first due " +
            "since {2}. Up to 20 that expire first: {5}. The full list is in the User Guide, chapter \"Admin Events\", section \"Certificates not renewed\". Correlation {0}.")]
    public void CertificatesExpiringUnrenewed(
        string CorrelationId, string SampleIds, string Since, string Condition,
        int Count, string Certificates) =>
        WriteEvent(6611, CorrelationId, SampleIds, Since, Condition, Count, Certificates);

    /// <summary>Admin Event 6612: as 6610, in place of 6608.</summary>
    [Event(6612, Version = 1, Level = EventLevel.Error, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificatesAndClients, Task = Tasks.CertificatesAndClients,
        Message = "{4} certificates this ACME Server issued expired without being renewed, the first due since {2}. The 20 that expired " +
            "first: {5}. Nothing more is written about these certificates. The full list is in the User Guide, chapter \"Admin Events\", section \"Certificates not renewed\". Correlation {0}.")]
    public void CertificatesExpiredUnrenewed(
        string CorrelationId, string SampleIds, string Since, string Condition,
        int Count, string Certificates) =>
        WriteEvent(6612, CorrelationId, SampleIds, Since, Condition, Count, Certificates);

    /// <summary>Admin Event 6613: as 6610, in place of 6609.</summary>
    [Event(6613, Version = 1, Level = EventLevel.Informational, Channel = EventChannel.Admin,
        Keywords = Keywords.CertificatesAndClients, Task = Tasks.CertificatesAndClients,
        Message = "{4} certificates that were overdue for renewal, the first since {2}, have been renewed or revoked. Up to 20 that " +
            "expire first: {5}. Nothing is left to do for them. The full list is in the User Guide, chapter \"Admin Events\", section \"Certificates not renewed\". Correlation {0}.")]
    public void CertificatesRenewalResolved(
        string CorrelationId, string SampleIds, string Since, string Condition,
        int Count, string Certificates) =>
        WriteEvent(6613, CorrelationId, SampleIds, Since, Condition, Count, Certificates);
}
