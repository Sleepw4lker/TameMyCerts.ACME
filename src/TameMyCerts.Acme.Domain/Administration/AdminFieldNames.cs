using TameMyCerts.Acme.Domain.Auditing;

namespace TameMyCerts.Acme.Domain.Administration;

/// <summary>
/// The names Admin Event fields are carried under. A collector filters on these, so they are as
/// permanent as the identifiers: a field is never renamed, only added (ADR 0023).
/// </summary>
public static class AdminFieldNames
{
    // The common envelope, in payload order.

    /// <summary>
    /// The request's or background run's correlation identifier, which finds the Diagnostic Log
    /// lines of a single occurrence; <c>-</c> when none applies.
    /// </summary>
    public const string CorrelationId = AuditFieldNames.CorrelationId;

    /// <summary>
    /// Up to <see cref="AdminEventEnvelope.MaximumSampleIds"/> identifiers of Accounts, Orders or
    /// Authorizations, space-separated, that an aggregate condition was counted from; empty for a
    /// single occurrence.
    /// </summary>
    public const string SampleIds = "SampleIds";

    /// <summary>When the condition began, in ISO 8601 UTC.</summary>
    public const string Since = "Since";

    /// <summary>
    /// The condition's key: the same on the event that begins it, any that repeats or escalates it,
    /// and the one that clears it, so that a collector can pair them.
    /// </summary>
    public const string Condition = "Condition";

    /// <summary>The common envelope's fields, in the order every Admin Event's payload starts with.</summary>
    public static readonly IReadOnlyList<string> Envelope = [CorrelationId, SampleIds, Since, Condition];

    // Fields of individual events, in alphabetical order.

    /// <summary>The Account's identifier, the last segment of its URL.</summary>
    public const string AccountId = AuditFieldNames.AccountId;

    /// <summary>How many distinct Accounts the failures or certificates an aggregate counted came from.</summary>
    public const string Accounts = "Accounts";

    /// <summary>The SHA-256 thumbprint of the Account's key (RFC 7638).</summary>
    public const string AccountThumbprint = AuditFieldNames.AccountThumbprint;

    /// <summary>IP addresses, separated by spaces.</summary>
    public const string Addresses = "Addresses";

    /// <summary>How many Validation attempts in the window got an answer from an authoritative name server.</summary>
    public const string AnsweredAttempts = "AnsweredAttempts";

    /// <summary>How many calls the ACME Server has in flight to the Certification Authority.</summary>
    public const string CallsInFlight = "CallsInFlight";

    /// <summary>What caused a one-off event: the case that applies, a stable word a collector may match on.</summary>
    public const string Cause = "Cause";

    /// <summary>
    /// Certificates by their serial number, each with its first Identifier, how many more it has,
    /// and when it expires, separated by <c>; </c>: <c>1A2B www.example.com (+1) 2027-03-01T12:00:00Z</c>.
    /// </summary>
    public const string Certificates = "Certificates";

    /// <summary>How many certificates an aggregate counted.</summary>
    public const string CertificateCount = "CertificateCount";

    /// <summary>The serial number of a certificate, or <c>-</c> when it is not known.</summary>
    public const string CertificateSerialNumber = AuditFieldNames.CertificateSerialNumber;

    /// <summary>The Certificate Template's <c>cn</c>.</summary>
    public const string CertificateTemplate = AuditFieldNames.CertificateTemplate;

    /// <summary>Certificate Templates by their <c>cn</c>, separated by spaces.</summary>
    public const string CertificateTemplates = "CertificateTemplates";

    /// <summary>Certification Authorities by name, separated by spaces.</summary>
    public const string CertificationAuthorities = "CertificationAuthorities";

    /// <summary>The Certification Authority's <c>cn</c>.</summary>
    public const string CertificationAuthority = AuditFieldNames.CertificationAuthority;

    /// <summary>The type of the Challenge attempted, for example <c>http-01</c>.</summary>
    public const string ChallengeType = AuditFieldNames.ChallengeType;

    /// <summary>The identifier of the Admin Event whose condition has cleared.</summary>
    public const string ClearedEventId = "ClearedEventId";

    /// <summary>The command an administrator runs to act on the event, or <c>-</c> when there is none to give.</summary>
    public const string Command = "Command";

    /// <summary>How many Validation attempts in the window made their connection to a Connection Target.</summary>
    public const string ConnectedAttempts = "ConnectedAttempts";

    /// <summary>How many Validation attempts in the window tried to connect to a Connection Target.</summary>
    public const string ConnectionAttempts = "ConnectionAttempts";

    /// <summary>How many attempts in a row have failed.</summary>
    public const string ConsecutiveFailures = "ConsecutiveFailures";

    /// <summary>How many events of a kind the event stands for.</summary>
    public const string Count = "Count";

    /// <summary>The cycle a work unit runs in: <c>background</c> or <c>discovery</c>.</summary>
    public const string Cycle = "Cycle";

    /// <summary>How many denials an aggregate counted.</summary>
    public const string Denials = "Denials";

    /// <summary>
    /// What the Certification Authority said, in its own words and locale, or what the ACME Server
    /// found wrong with its answer.
    /// </summary>
    public const string Detail = "Detail";

    /// <summary>The Certification Authority's disposition message for the latest denial, in its own words and locale.</summary>
    public const string DispositionMessage = AuditFieldNames.DispositionMessage;

    /// <summary>A DNS name the ACME Server asked about, without a trailing dot.</summary>
    public const string DomainName = "DomainName";

    /// <summary>What the client was told of the last failure, as its problem document's detail.</summary>
    public const string ErrorDetail = AuditFieldNames.ErrorDetail;

    /// <summary>The ACME problem type of the last failure.</summary>
    public const string ErrorType = AuditFieldNames.ErrorType;

    /// <summary>
    /// The extended key usages a request asks for, by the names the Readiness Report gives them,
    /// separated by <c> + </c>: <c>Client Authentication</c>.
    /// </summary>
    public const string ExtendedKeyUsages = "ExtendedKeyUsages";

    /// <summary>The full name of an exception's type, such as <c>System.InvalidOperationException</c>.</summary>
    public const string ExceptionType = "ExceptionType";

    /// <summary>When a certificate expires, in ISO 8601 UTC.</summary>
    public const string ExpiresAt = "ExpiresAt";

    /// <summary>How many Validation attempts in the window failed in the way the event counts.</summary>
    public const string FailedAttempts = "FailedAttempts";

    /// <summary>How many writes failed while the condition lasted.</summary>
    public const string FailedWrites = "FailedWrites";

    /// <summary>
    /// The failure classes an aggregate counted, each with its count, space-separated:
    /// <c>connect-timeout=12 host-unreachable=3</c>.
    /// </summary>
    public const string FailureClasses = "FailureClasses";

    /// <summary>What the validators refused, one sentence each.</summary>
    public const string Failures = AuditFieldNames.Failures;

    /// <summary>How many Validation attempts in the window connected over IPv4 after their IPv6 connection failed.</summary>
    public const string FallbackAttempts = "FallbackAttempts";

    /// <summary>The <c>HRESULT</c> the Certification Authority reported, formatted <c>0x80094800</c>.</summary>
    public const string HResult = AuditFieldNames.HResult;

    /// <summary>The host name of <c>Acme:BaseUrl</c>, which the HTTPS binding presents its certificate for.</summary>
    public const string HostName = "HostName";

    /// <summary>The SHA-1 thumbprint of the certificate the HTTPS binding presents, uppercase hex, as the certificate store shows it.</summary>
    public const string HttpsCertificateThumbprint = "HttpsCertificateThumbprint";

    /// <summary>How many calls to the Certification Authority have been in flight for longer than a call ever should.</summary>
    public const string HungCalls = "HungCalls";

    /// <summary>An Identifier as type and value, <c>dns:www.example.com</c>, or <c>-</c> when the event is about none.</summary>
    public const string Identifier = AuditFieldNames.Identifier;

    /// <summary>The thumbprint of the Request Agent Certificate that signs while a newer one is passed over.</summary>
    public const string InUseCertificateThumbprint = "InUseCertificateThumbprint";

    /// <summary>How many Validation attempts in the window connected over IPv6.</summary>
    public const string Ipv6Connections = "Ipv6Connections";

    /// <summary>
    /// Kinds of keys as a sentence names them, separated by <c> or </c>:
    /// <c>RSA keys of 2048 bits or ECDSA P-256 keys</c>.
    /// </summary>
    public const string Keys = "Keys";

    /// <summary>When Active Directory was last read successfully, in ISO 8601 UTC, or <c>-</c> when it never was.</summary>
    public const string LastRefreshedAt = "LastRefreshedAt";

    /// <summary>The database's size limit in bytes.</summary>
    public const string LimitBytes = AuditFieldNames.LimitBytes;

    /// <summary>The largest size a channel may grow to, in bytes.</summary>
    public const string MaximumBytes = "MaximumBytes";

    /// <summary>How far back the audit channel is expected to reach, in seconds (<c>Acme:Health:AuditChannelMinimumRetention</c>).</summary>
    public const string MinimumRetentionSeconds = "MinimumRetentionSeconds";

    /// <summary>A name more than one thing goes by.</summary>
    public const string Name = "Name";

    /// <summary>Name server host names, separated by spaces.</summary>
    public const string NameServers = "NameServers";

    /// <summary>How many distinct networks (an IPv4 /24 or an IPv6 /48) the failures an aggregate counted went to.</summary>
    public const string Networks = "Networks";

    /// <summary>A certificate's expiry, in ISO 8601 UTC.</summary>
    public const string NotAfter = AuditFieldNames.NotAfter;

    /// <summary>How many times the condition occurred since it began.</summary>
    public const string Occurrences = "Occurrences";

    /// <summary>What the ACME Server was doing when the condition occurred: a stable word a collector may match on.</summary>
    public const string Operation = "Operation";

    /// <summary>The Order's identifier, or <c>-</c> when there is none.</summary>
    public const string OrderId = AuditFieldNames.OrderId;

    /// <summary>How many Challenges have been due for longer than the threshold.</summary>
    public const string OverdueChallenges = "OverdueChallenges";

    /// <summary>The share of the database's size limit in use, to one decimal place.</summary>
    public const string Percentage = AuditFieldNames.Percentage;

    /// <summary>The protocol a connection negotiated, as .NET names it: <c>Tls</c> for TLS 1.0, <c>Tls11</c> for TLS 1.1.</summary>
    public const string Protocol = "Protocol";

    /// <summary>The Published Templates a condition affects, each as <c>CertificationAuthority/CertificateTemplate</c>, separated by <c>; </c>.</summary>
    public const string PublishedTemplates = "PublishedTemplates";

    /// <summary>How many Validation attempts in the window asked the authoritative name servers of a zone.</summary>
    public const string QueryAttempts = "QueryAttempts";

    /// <summary>Why, in the words of whatever failed or refused.</summary>
    public const string Reason = AuditFieldNames.Reason;

    /// <summary>The thumbprint of a Request Agent Certificate, as the certificate store shows it.</summary>
    public const string RequestAgentCertificateThumbprint = AuditFieldNames.RequestAgentCertificateThumbprint;

    /// <summary>The Certification Authority's request identifier, or <c>-</c> when it is not known.</summary>
    public const string RequestId = AuditFieldNames.RequestId;

    /// <summary>
    /// How a condition ended: <c>Renewed</c> or <c>Revoked</c> for a certificate not renewed;
    /// <c>Succeeded</c>, <c>NoLongerSeen</c> or <c>AccountDeactivated</c> for a client that kept failing.
    /// </summary>
    public const string Resolution = "Resolution";

    /// <summary>How far back the audit channel reaches, in seconds: the age of its oldest event.</summary>
    public const string RetentionSeconds = "RetentionSeconds";

    /// <summary>
    /// What became of the ACME Server's own attempt to revoke a certificate, in the words of Audit
    /// Event 2001: <c>RevocationFailed</c> or <c>RequiresManualRevocation</c>; <c>-</c> when none was made.
    /// </summary>
    public const string RevocationOutcome = AuditFieldNames.RevocationOutcome;

    /// <summary>The configuration section's path, for example <c>Acme:Validation</c>.</summary>
    public const string Section = AuditFieldNames.Section;

    /// <summary>The address the Account's last verified request came from, or <c>-</c> when this ACME Server has not seen one since it started.</summary>
    public const string SourceAddress = AuditFieldNames.SourceAddress;

    /// <summary>
    /// The serial numbers of the later certificates that renewed a certificate's names, space-separated,
    /// or <c>-</c> when there are none.
    /// </summary>
    public const string SuccessorSerialNumbers = "SuccessorSerialNumbers";

    /// <summary>The identifiers of the events held back, each with its count: <c>6001=12 6100=3</c>.</summary>
    public const string SuppressedEventIds = "SuppressedEventIds";

    /// <summary>How many Admin Events the flood control held back.</summary>
    public const string SuppressedEvents = "SuppressedEvents";

    /// <summary>How many distinct hosts the failures an aggregate counted were for.</summary>
    public const string Targets = "Targets";

    /// <summary>How long a condition may last before it is reported, in seconds.</summary>
    public const string ThresholdSeconds = "ThresholdSeconds";

    /// <summary>How many Validation attempts in the window got no answer from any authoritative name server they asked.</summary>
    public const string UnansweredAttempts = "UnansweredAttempts";

    /// <summary>
    /// The Identifiers of a certificate that no later certificate covers, space-separated, each as
    /// type and value: <c>dns:www.example.com</c>.
    /// </summary>
    public const string UnrenewedIdentifiers = "UnrenewedIdentifiers";

    /// <summary>When the span an event describes ended, in ISO 8601 UTC.</summary>
    public const string Until = "Until";

    /// <summary>The database's size in use, in bytes.</summary>
    public const string UsedBytes = AuditFieldNames.UsedBytes;

    /// <summary>The name of a background or discovery work unit.</summary>
    public const string WorkUnit = "WorkUnit";

    /// <summary>How many distinct zones the failures an aggregate counted asked the name servers of.</summary>
    public const string Zones = "Zones";
}
