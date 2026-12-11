namespace TameMyCerts.Acme.Domain.Auditing;

/// <summary>
/// The names Audit Event fields are carried under. A collector filters on these, so they are as
/// permanent as the identifiers: a field is never renamed, only added.
/// </summary>
public static class AuditFieldNames
{
    // The common envelope, in payload order.
    /// <summary>Ties the event to its request or background run, and to the Diagnostic Log lines written alongside it.</summary>
    public const string CorrelationId = "CorrelationId";

    /// <summary>The Certification Authority the event concerns; empty when it concerns none.</summary>
    public const string CertificationAuthority = "CertificationAuthority";

    /// <summary>The <c>cn</c> of the Certificate Template the event concerns; empty when it concerns none.</summary>
    public const string CertificateTemplate = "CertificateTemplate";

    /// <summary>
    /// The <c>msPKI-Cert-Template-OID</c> of the Certificate Template the event concerns, which identifies it
    /// (a duplicate is a different template, ADR 0063); empty when it concerns none.
    /// </summary>
    public const string CertificateTemplateOid = "CertificateTemplateOid";

    /// <summary>The RFC 7638 thumbprint of the Account key involved; empty when none was.</summary>
    public const string AccountThumbprint = "AccountThumbprint";

    /// <summary>The Account's opaque identifier, as in its URL; empty when no Account was involved.</summary>
    public const string AccountId = "AccountId";

    /// <summary>What happened, in one word fixed per event, such as <c>Issued</c> or <c>Refused</c>.</summary>
    public const string Outcome = "Outcome";

    /// <summary>The common envelope's fields, in the order every event's payload starts with.</summary>
    public static readonly IReadOnlyList<string> Envelope =
    [
        CorrelationId,
        CertificationAuthority,
        CertificateTemplate,
        CertificateTemplateOid,
        AccountThumbprint,
        AccountId,
        Outcome,
    ];

    // Subjects.
    /// <summary>The Order's opaque identifier, as in its URL.</summary>
    public const string OrderId = "OrderId";

    /// <summary>An Order's Identifiers, type-prefixed, sorted and space-separated (<see cref="AuditEvents.Describe"/>).</summary>
    public const string Identifiers = "Identifiers";

    /// <summary>How many Identifiers the Order holds, so that a cut <see cref="Identifiers"/> field still says how many there were.</summary>
    public const string IdentifierCount = "IdentifierCount";

    /// <summary>
    /// The Order's Identifier set as one key (<see cref="Orders.Identifier.SetHash"/>): the value the
    /// Issuance Record stores and the duplicate certificate limit counts by, so that an event whose
    /// <see cref="Identifiers"/> field was cut still finds its Issuance Records.
    /// </summary>
    public const string IdentifierSetHash = "IdentifierSetHash";

    /// <summary>The one Identifier an Authorization is for, written as <see cref="Identifiers"/> writes each.</summary>
    public const string Identifier = "Identifier";

    /// <summary>The Authorization's opaque identifier, as in its URL.</summary>
    public const string AuthorizationId = "AuthorizationId";

    /// <summary>The certificate's serial number, uppercase hex.</summary>
    public const string CertificateSerialNumber = "CertificateSerialNumber";

    /// <summary>The issuer's key identifier from the certificate's authority key identifier extension, uppercase hex.</summary>
    public const string IssuerKeyIdentifier = "IssuerKeyIdentifier";

    /// <summary>The SHA-256 of the certificate, uppercase hex.</summary>
    public const string CertificateThumbprint = "CertificateThumbprint";

    /// <summary>
    /// The serial number of the Predecessor Certificate the Order replaced, uppercase hex, or
    /// empty when the Order named none. What answers "which certificate did this one supersede",
    /// which the CA database cannot.
    /// </summary>
    public const string PredecessorCertificateSerialNumber = "PredecessorCertificateSerialNumber";

    /// <summary>
    /// The issuer key identifier of the Predecessor Certificate the Order replaced, uppercase hex,
    /// or empty when the Order named none. With the serial number, what names that certificate.
    /// </summary>
    public const string PredecessorIssuerKeyIdentifier = "PredecessorIssuerKeyIdentifier";

    /// <summary>
    /// The thumbprint of the Request Agent Certificate that signed the submission, as the
    /// certificate stores print it, or empty when the submission carried no Request Agent
    /// Signature — which is every submission against a Certificate Template that demands none
    /// (ADR 0042).
    /// </summary>
    public const string RequestAgentCertificateThumbprint = "RequestAgentCertificateThumbprint";

    /// <summary>
    /// Per name, the type of the Challenge that proved it, as positions in <see cref="Identifiers"/>
    /// grouped by type (<see cref="Orders.Identifier.JoinPositions"/>), for example
    /// <c>dns-01=1-2 http-01=3-4</c>: bounded by the number of names, not their length. The
    /// <c>TmcAcmeValidations</c> request attribute carries only the distinct types.
    /// </summary>
    public const string Validation = "Validation";

    // Who asked.
    /// <summary>The Client Address: the network address the request came from, or through a Trusted Proxy the last hop of its <c>X-Forwarded-For</c>.</summary>
    public const string SourceAddress = "SourceAddress";

    /// <summary>The client's <c>User-Agent</c>: with the source address, the only record of who asked.</summary>
    public const string UserAgent = "UserAgent";

    /// <summary>
    /// The address of the Trusted Proxy a request came through, whose <c>X-Forwarded-For</c> named
    /// the <see cref="SourceAddress"/>; empty when the request was attributed to its connection's own address.
    /// </summary>
    public const string ProxyAddress = "ProxyAddress";

    /// <summary>When the Account was registered, ISO 8601 UTC.</summary>
    public const string CreatedAt = "CreatedAt";

    /// <summary>When the Account's key last signed a request that verified, ISO 8601 UTC.</summary>
    public const string LastSeenAt = "LastSeenAt";

    /// <summary>The thumbprint of the key an Account had before a key rollover.</summary>
    public const string PreviousAccountThumbprint = "PreviousAccountThumbprint";

    /// <summary>The thumbprint of the key that signed a refused revocation request.</summary>
    public const string RequesterKeyThumbprint = "RequesterKeyThumbprint";

    /// <summary>On whose authority a revocation was made: the ordering Account, an authorized Account, the certificate key, or the ACME Server.</summary>
    public const string RevokedBy = "RevokedBy";

    /// <summary>The Account the Issuance Record links a revoked certificate to; the envelope's <see cref="AccountId"/> names the revoker.</summary>
    public const string OrderingAccountId = "OrderingAccountId";

    // Issuance and revocation specifics.
    /// <summary>The Certification Authority's own request identifier.</summary>
    public const string RequestId = "RequestId";

    /// <summary>The Certificate Template's Template Revision.</summary>
    public const string TemplateRevision = "TemplateRevision";

    /// <summary>The SHA-256 of the CSR, which the Certification Authority stores as the request's hash: how a request is found there.</summary>
    public const string CsrHash = "CsrHash";

    /// <summary>The certificate's expiry, ISO 8601 UTC.</summary>
    public const string NotAfter = "NotAfter";

    /// <summary>How an issued certificate differs from its Order: other names, or another key.</summary>
    public const string Mismatch = "Mismatch";

    /// <summary>Whether the ACME Server managed to revoke a certificate that failed verification.</summary>
    public const string RevocationOutcome = "RevocationOutcome";

    /// <summary>The HRESULT and message of a revocation that failed, empty when it did not.</summary>
    public const string RevocationFailureReason = "RevocationFailureReason";

    /// <summary>The HRESULT of a failed call to the Certification Authority, formatted <c>0x80070005</c>.</summary>
    public const string HResult = "HResult";

    /// <summary>The Certification Authority's or the system's text for a failed call.</summary>
    public const string ErrorMessage = "ErrorMessage";

    /// <summary>How long, in whole seconds, the client was told to wait before ordering the same Identifiers again.</summary>
    public const string RetryAfterSeconds = "RetryAfterSeconds";

    /// <summary>The Certification Authority's disposition code for the request.</summary>
    public const string DispositionCode = "DispositionCode";

    /// <summary>The Certification Authority's own words about the request, in its locale.</summary>
    public const string DispositionMessage = "DispositionMessage";

    /// <summary>When the submission intent was recorded, ISO 8601 UTC.</summary>
    public const string SubmittedAt = "SubmittedAt";

    /// <summary>When the submission was found orphaned, ISO 8601 UTC.</summary>
    public const string DetectedAt = "DetectedAt";

    /// <summary>The RFC 5280 revocation reason code, the number a collector filters on.</summary>
    public const string ReasonCode = "ReasonCode";

    /// <summary>Why: a revocation reason by name, the explanation of a refusal, or what stops a Published Template being Servable.</summary>
    public const string Reason = "Reason";

    /// <summary>How many pending Authorizations were deactivated with an Account.</summary>
    public const string DeactivatedAuthorizations = "DeactivatedAuthorizations";

    /// <summary>The type of the Challenge attempted, for example <c>http-01</c>.</summary>
    public const string ChallengeType = "ChallengeType";

    /// <summary>The problem type the client of a failed Authorization was told.</summary>
    public const string ErrorType = "ErrorType";

    /// <summary>The problem detail the client of a failed Authorization was told.</summary>
    public const string ErrorDetail = "ErrorDetail";

    // Service and infrastructure.
    /// <summary>The ACME Server's build version.</summary>
    public const string Version = "Version";

    /// <summary>The operating system and runtime.</summary>
    public const string Platform = "Platform";

    /// <summary>A one-line summary of the configuration. The connection string is named as set or not, never quoted.</summary>
    public const string Configuration = "Configuration";

    /// <summary>How many Published Templates are Servable.</summary>
    public const string PublishedTemplateCount = "PublishedTemplateCount";

    /// <summary>The settings a reload changed, secret values redacted.</summary>
    public const string Changes = "Changes";

    /// <summary>The configuration section a rejected reload concerned, as its path, for example <c>Acme:Validation</c>.</summary>
    public const string Section = "Section";

    /// <summary>Why each value of a rejected section was refused, one sentence per value, naming the setting.</summary>
    public const string Failures = "Failures";

    /// <summary>The database's current size in bytes.</summary>
    public const string UsedBytes = "UsedBytes";

    /// <summary>The database's size limit in bytes.</summary>
    public const string LimitBytes = "LimitBytes";

    /// <summary>The used share of the size limit, as a percentage to one decimal place.</summary>
    public const string Percentage = "Percentage";

    /// <summary>When this node first measured the database at its size limit, ISO 8601 UTC.</summary>
    public const string FullSince = "FullSince";

    /// <summary>When a Certification Authority was first found unreachable, ISO 8601 UTC.</summary>
    public const string UnreachableSince = "UnreachableSince";

    /// <summary>When a Certification Authority's administration interface was first found unusable, ISO 8601 UTC.</summary>
    public const string UnusableSince = "UnusableSince";

    /// <summary>The identifier of the Audit Event that could not be written.</summary>
    public const string FailedEventId = "FailedEventId";

    /// <summary>The name of the Audit Event that could not be written.</summary>
    public const string FailedEventName = "FailedEventName";

    /// <summary>Why the write failed.</summary>
    public const string Error = "Error";
}
