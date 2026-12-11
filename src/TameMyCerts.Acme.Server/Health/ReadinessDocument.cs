using System.Text.Json.Serialization;

namespace TameMyCerts.Acme.Server.Health;

/// <summary>
/// The readiness report: everything the ACME Server needs in order to work, and how each of those
/// things is faring.
/// </summary>
/// <remarks>
/// <para>
/// This document is an interface with monitoring, so its member names and its state words are as
/// stable as the Audit Event identifiers are, and it is asserted on the wire rather than through
/// a deserialised object.
/// </para>
/// <para>
/// The status code answers one question only — should this node be sent traffic — and the body
/// answers the rest. A degraded ACME Server still answers 200: a database at its size limit is a
/// reason to page an administrator and never a reason to take the node out of rotation, since
/// revocation is exactly what still works (ADR 0021, ADR 0028).
/// </para>
/// </remarks>
public sealed record ReadinessDocument
{
    /// <summary>Whether this node should be sent traffic: everything but <see cref="HealthState.Unhealthy"/>.</summary>
    [JsonIgnore]
    public bool IsReady => Status is not HealthState.Unhealthy;

    /// <summary>The worst state of the parts below: what the node as a whole is.</summary>
    [JsonPropertyName("status")]
    [JsonPropertyOrder(1)]
    [JsonConverter(typeof(HealthStateConverter))]
    public required HealthState Status { get; init; }

    /// <summary>When the report was assembled.</summary>
    [JsonPropertyName("checkedAt")]
    [JsonPropertyOrder(2)]
    public required string CheckedAt { get; init; }

    /// <summary>The database: reachability and how full it is.</summary>
    [JsonPropertyName("database")]
    [JsonPropertyOrder(3)]
    public required DatabaseHealthDocument Database { get; init; }

    /// <summary>How current the view of Active Directory is.</summary>
    [JsonPropertyName("discovery")]
    [JsonPropertyOrder(4)]
    public required DiscoveryHealthDocument Discovery { get; init; }

    /// <summary>Each Certification Authority served, as the last connect-only probe found it.</summary>
    [JsonPropertyName("certificationAuthorities")]
    [JsonPropertyOrder(5)]
    public required IReadOnlyList<CertificationAuthorityHealthDocument> CertificationAuthorities { get; init; }

    /// <summary>Whether this host can revoke while revocation is enabled (ADR 0015).</summary>
    [JsonPropertyName("revocation")]
    [JsonPropertyOrder(6)]
    public required RevocationHealthDocument Revocation { get; init; }

    /// <summary>Whether the Validation engine attempts Challenges in time, as the background cycle last measured its queue.</summary>
    [JsonPropertyName("validation")]
    [JsonPropertyOrder(7)]
    public required ValidationHealthDocument Validation { get; init; }

    /// <summary>The audit sink, as its last real write went.</summary>
    [JsonPropertyName("auditSink")]
    [JsonPropertyOrder(8)]
    public required SinkHealthDocument AuditSink { get; init; }

    /// <summary>The Diagnostic Log, as its last real write went.</summary>
    [JsonPropertyName("diagnosticLog")]
    [JsonPropertyOrder(9)]
    public required SinkHealthDocument DiagnosticLog { get; init; }

    /// <summary>How full the audit channel is and how far back it still reaches.</summary>
    [JsonPropertyName("auditChannel")]
    [JsonPropertyOrder(10)]
    public required AuditChannelHealthDocument AuditChannel { get; init; }

    /// <summary>Whether Admin Events reach the Admin channel (ADR 0009).</summary>
    [JsonPropertyName("adminChannel")]
    [JsonPropertyOrder(11)]
    public required AdminChannelHealthDocument AdminChannel { get; init; }

    /// <summary>Whether every edit of the settings file since the start has taken effect (ADR 0059).</summary>
    [JsonPropertyName("configuration")]
    [JsonPropertyOrder(12)]
    public required ConfigurationHealthDocument Configuration { get; init; }

    /// <summary>Whether a background or discovery work unit keeps failing.</summary>
    [JsonPropertyName("backgroundWork")]
    [JsonPropertyOrder(13)]
    public required BackgroundWorkHealthDocument BackgroundWork { get; init; }

    /// <summary>
    /// One entry per Published Template whose Certificate Template requires an authorized
    /// signature, and absent altogether when none does — which is every deployment that does not
    /// use Request Agent Certificates (ADR 0042).
    /// </summary>
    [JsonPropertyName("requestAgentCertificates")]
    [JsonPropertyOrder(14)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<RequestAgentCertificateHealthDocument>? RequestAgentCertificates { get; init; }

    /// <summary>
    /// Every certificate in the local machine's personal store that carries the Certificate Request
    /// Agent extended key usage, as discovery last read it, whether or not any Certificate Template
    /// requires a signature; absent when the store holds none. Facts only: no entry carries a
    /// state, and none contributes to <see cref="Status"/>, so that a host merely holding such a
    /// certificate degrades nothing. It is what an administrator confirms a certificate by before
    /// a template requires the signature.
    /// </summary>
    [JsonPropertyName("requestAgentCertificatesInStore")]
    [JsonPropertyOrder(15)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<RequestAgentCertificateInStoreDocument>? RequestAgentCertificatesInStore { get; init; }
}

/// <summary>
/// One certificate in the local machine's personal store carrying the Certificate Request Agent
/// extended key usage, described by what it says about itself and whether its private key opens.
/// Not a judgement: which certificate a Certificate Template signs with is
/// <see cref="RequestAgentCertificateHealthDocument"/>'s to say.
/// </summary>
public sealed record RequestAgentCertificateInStoreDocument
{
    /// <summary>The thumbprint, as <c>certlm.msc</c> shows it.</summary>
    [JsonPropertyName("thumbprint")]
    [JsonPropertyOrder(1)]
    public required string Thumbprint { get; init; }

    /// <summary>When the validity period starts.</summary>
    [JsonPropertyName("notBefore")]
    [JsonPropertyOrder(2)]
    public required string NotBefore { get; init; }

    /// <summary>When the validity period ends.</summary>
    [JsonPropertyName("notAfter")]
    [JsonPropertyOrder(3)]
    public required string NotAfter { get; init; }

    /// <summary>The object identifiers of its extended key usages, in ordinal order.</summary>
    [JsonPropertyName("applicationPolicies")]
    [JsonPropertyOrder(4)]
    public required IReadOnlyList<string> ApplicationPolicies { get; init; }

    /// <summary>The object identifiers of its certificate policies, in ordinal order; empty when it carries none.</summary>
    [JsonPropertyName("issuancePolicies")]
    [JsonPropertyOrder(5)]
    public required IReadOnlyList<string> IssuancePolicies { get; init; }

    /// <summary>Whether the identity this ACME Server runs as could open the private key when the store was read.</summary>
    [JsonPropertyName("privateKeyOpens")]
    [JsonPropertyOrder(6)]
    public required bool PrivateKeyOpens { get; init; }
}

/// <summary>
/// The settings file's standing: healthy while every reload since the start took effect, degraded
/// while some section's last edit was rejected and its previous values are still in force.
/// </summary>
public sealed record ConfigurationHealthDocument
{
    /// <summary>Healthy, or degraded while a section stands rejected.</summary>
    [JsonPropertyName("status")]
    [JsonPropertyOrder(1)]
    [JsonConverter(typeof(HealthStateConverter))]
    public required HealthState Status { get; init; }

    /// <summary>Every section whose last reload was refused, absent when none is.</summary>
    [JsonPropertyName("rejected")]
    [JsonPropertyOrder(2)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<ConfigurationRejectionDocument>? Rejected { get; init; }

    /// <summary>What to do, present while degraded.</summary>
    [JsonPropertyName("detail")]
    [JsonPropertyOrder(3)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Detail { get; init; }

    /// <summary>
    /// Signs that the Trusted Proxies and the reverse proxy in front disagree, absent when there
    /// are none: a Trusted Proxy's request without <c>X-Forwarded-For</c>, and the header from an
    /// address the list does not name. A warning never changes the status.
    /// </summary>
    [JsonPropertyName("warnings")]
    [JsonPropertyOrder(4)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<CertificationAuthorityWarningDocument>? Warnings { get; init; }
}

/// <summary>
/// The Validation engine, judged by its queue: healthy while no Challenge has been due for longer
/// than the threshold and the queue can be read, degraded otherwise and before the first
/// measurement. Never unhealthy: the node still serves everything but the proof of new Authorizations.
/// </summary>
public sealed record ValidationHealthDocument
{
    /// <summary>Healthy while the engine keeps up; degraded while it is stalled, or not yet measured.</summary>
    [JsonPropertyName("status")]
    [JsonPropertyOrder(1)]
    [JsonConverter(typeof(HealthStateConverter))]
    public required HealthState Status { get; init; }

    /// <summary>
    /// What the measurement found, in one of the words monitoring matches on:
    /// <c>running</c>, <c>stalled</c>, <c>queueUnreadable</c> or <c>notMeasured</c>.
    /// </summary>
    [JsonPropertyName("state")]
    [JsonPropertyOrder(2)]
    public required string State { get; init; }

    /// <summary>When the queue was last measured; absent before the first measurement.</summary>
    [JsonPropertyName("measuredAt")]
    [JsonPropertyOrder(3)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? MeasuredAt { get; init; }

    /// <summary>How long a Challenge may be due before it is overdue, in whole seconds; absent before the first measurement.</summary>
    [JsonPropertyName("thresholdSeconds")]
    [JsonPropertyOrder(4)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? ThresholdSeconds { get; init; }

    /// <summary>How many Challenges have been due for longer than the threshold; absent before the first measurement.</summary>
    [JsonPropertyName("overdueChallenges")]
    [JsonPropertyOrder(5)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? OverdueChallenges { get; init; }

    /// <summary>When the oldest overdue Challenge fell due; absent when none is overdue.</summary>
    [JsonPropertyName("oldestDueAt")]
    [JsonPropertyOrder(6)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? OldestDueAt { get; init; }

    /// <summary>Since when the queue could not be read; absent unless that has lasted longer than the threshold.</summary>
    [JsonPropertyName("queueUnreadableSince")]
    [JsonPropertyOrder(7)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? QueueUnreadableSince { get; init; }

    /// <summary>What it means and what to do, present unless healthy.</summary>
    [JsonPropertyName("detail")]
    [JsonPropertyOrder(8)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Detail { get; init; }
}

/// <summary>
/// The background and discovery work units: healthy while none has failed on the last three of
/// its attempts, degraded while one has. Never unhealthy, since the node still serves.
/// </summary>
public sealed record BackgroundWorkHealthDocument
{
    /// <summary>Healthy, or degraded while a work unit keeps failing.</summary>
    [JsonPropertyName("status")]
    [JsonPropertyOrder(1)]
    [JsonConverter(typeof(HealthStateConverter))]
    public required HealthState Status { get; init; }

    /// <summary>Every work unit that has failed on three consecutive attempts, absent when none has.</summary>
    [JsonPropertyName("failing")]
    [JsonPropertyOrder(2)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<FailingWorkUnitDocument>? Failing { get; init; }

    /// <summary>What it means and what to do, present while degraded.</summary>
    [JsonPropertyName("detail")]
    [JsonPropertyOrder(3)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Detail { get; init; }
}

/// <summary>One work unit whose recent attempts have all failed.</summary>
public sealed record FailingWorkUnitDocument
{
    /// <summary>The unit's name, as the Diagnostic Log line of each failure names it.</summary>
    [JsonPropertyName("workUnit")]
    [JsonPropertyOrder(1)]
    public required string WorkUnit { get; init; }

    /// <summary>The cycle that runs it: <c>background</c> or <c>discovery</c>.</summary>
    [JsonPropertyName("cycle")]
    [JsonPropertyOrder(2)]
    public required string Cycle { get; init; }

    /// <summary>How many attempts in a row have failed.</summary>
    [JsonPropertyName("consecutiveFailures")]
    [JsonPropertyOrder(3)]
    public required int ConsecutiveFailures { get; init; }

    /// <summary>When the first of them failed.</summary>
    [JsonPropertyName("failingSince")]
    [JsonPropertyOrder(4)]
    public required string FailingSince { get; init; }

    /// <summary>When the last of them failed.</summary>
    [JsonPropertyName("lastFailedAt")]
    [JsonPropertyOrder(5)]
    public required string LastFailedAt { get; init; }

    /// <summary>The message of what the last of them threw.</summary>
    [JsonPropertyName("lastFailure")]
    [JsonPropertyOrder(6)]
    public required string LastFailure { get; init; }
}

/// <summary>One configuration section whose last reload was refused.</summary>
public sealed record ConfigurationRejectionDocument
{
    /// <summary>The section's path, for example <c>Acme:Validation</c>.</summary>
    [JsonPropertyName("section")]
    [JsonPropertyOrder(1)]
    public required string Section { get; init; }

    /// <summary>When the reload was refused.</summary>
    [JsonPropertyName("rejectedAt")]
    [JsonPropertyOrder(2)]
    public required string RejectedAt { get; init; }

    /// <summary>Why each value was refused, one sentence per value, naming the setting.</summary>
    [JsonPropertyName("failures")]
    [JsonPropertyOrder(3)]
    public required IReadOnlyList<string> Failures { get; init; }
}

/// <summary>
/// The Request Agent Certificate standing behind one Published Template whose Certificate Template
/// demands an authorized signature.
/// </summary>
/// <remarks>
/// This is the one part of the ACME Server that stops working on a date rather than for a reason,
/// and the one that an autoenrolled renewal can quietly disarm by rebuilding a private key's
/// permissions without the identity this server runs as. Both show up here before they show up as
/// failed Orders.
/// </remarks>
public sealed record RequestAgentCertificateHealthDocument
{
    /// <summary>The <c>cn</c> of the Certification Authority the Certificate Template is published on.</summary>
    [JsonPropertyName("certificationAuthority")]
    [JsonPropertyOrder(1)]
    public required string CertificationAuthority { get; init; }

    /// <summary>The <c>cn</c> of the Certificate Template that demands the signature.</summary>
    [JsonPropertyName("certificateTemplate")]
    [JsonPropertyOrder(2)]
    public required string CertificateTemplate { get; init; }

    /// <summary>
    /// Degraded when no certificate is available, when the one in use is close enough to expiry to
    /// act on, or when a newer one is being passed over because its private key cannot be read.
    /// Never unhealthy: every other Certificate Template is unaffected (ADR 0028).
    /// </summary>
    [JsonPropertyName("status")]
    [JsonPropertyOrder(3)]
    [JsonConverter(typeof(HealthStateConverter))]
    public required HealthState Status { get; init; }

    /// <summary>The thumbprint of the certificate in use, or null when none is.</summary>
    [JsonPropertyName("thumbprint")]
    [JsonPropertyOrder(4)]
    public string? Thumbprint { get; init; }

    /// <summary>When the certificate in use expires, or null when none is in use.</summary>
    [JsonPropertyName("expiresAt")]
    [JsonPropertyOrder(5)]
    public string? ExpiresAt { get; init; }

    /// <summary>How long the certificate in use has left, in seconds; negative never appears, since an expired certificate is not in use.</summary>
    [JsonPropertyName("remainingSeconds")]
    [JsonPropertyOrder(6)]
    public long? RemainingSeconds { get; init; }

    /// <summary>What to act on, or null when there is nothing.</summary>
    [JsonPropertyName("detail")]
    [JsonPropertyOrder(7)]
    public string? Detail { get; init; }
}

/// <summary>
/// The database as the last measurement found it (ADR 0021): reachable because the measurement is
/// a real query against it, and as full as it said.
/// </summary>
public sealed record DatabaseHealthDocument
{
    /// <summary>
    /// Unhealthy when the last measurement failed, the database being unreachable, or while its schema
    /// has not been checked yet (ADR 0029); degraded before the first measurement or past the warning
    /// threshold.
    /// </summary>
    [JsonPropertyName("status")]
    [JsonPropertyOrder(1)]
    [JsonConverter(typeof(HealthStateConverter))]
    public required HealthState Status { get; init; }

    /// <summary>Normal, warning or full: the three steps that change what the ACME Server does.</summary>
    [JsonPropertyName("level")]
    [JsonPropertyOrder(2)]
    public string? Level { get; init; }

    /// <summary>The space in use at the last measurement, in bytes.</summary>
    [JsonPropertyName("usedBytes")]
    [JsonPropertyOrder(3)]
    public long? UsedBytes { get; init; }

    /// <summary>The size limit the database is held to, in bytes.</summary>
    [JsonPropertyName("limitBytes")]
    [JsonPropertyOrder(4)]
    public long? LimitBytes { get; init; }

    /// <summary>Used space as a percentage of the limit, to one decimal place.</summary>
    [JsonPropertyName("percentage")]
    [JsonPropertyOrder(5)]
    public double? Percentage { get; init; }

    /// <summary>When the last successful measurement was taken.</summary>
    [JsonPropertyName("measuredAt")]
    [JsonPropertyOrder(6)]
    public string? MeasuredAt { get; init; }

    /// <summary>
    /// That the schema has not been checked yet, why the last measurement failed, or that none has
    /// been taken yet; null otherwise.
    /// </summary>
    [JsonPropertyName("detail")]
    [JsonPropertyOrder(7)]
    public string? Detail { get; init; }
}

/// <summary>
/// How current the view of Active Directory is. The age is the point of it: a domain controller
/// outage is invisible while the last known good view is served (ADR 0055), and this is what makes
/// it visible.
/// </summary>
public sealed record DiscoveryHealthDocument
{
    /// <summary>
    /// Unhealthy when Active Directory has never been read, or when the view makes no Certificate
    /// Template Servable, so that the directory is refused (ADR 0055); degraded when the view is stale.
    /// </summary>
    [JsonPropertyName("status")]
    [JsonPropertyOrder(1)]
    [JsonConverter(typeof(HealthStateConverter))]
    public required HealthState Status { get; init; }

    /// <summary>When the view being served was read, or null when it never has been.</summary>
    [JsonPropertyName("lastRefreshedAt")]
    [JsonPropertyOrder(2)]
    public string? LastRefreshedAt { get; init; }

    /// <summary>How long ago the view being served was read, in seconds.</summary>
    [JsonPropertyName("ageSeconds")]
    [JsonPropertyOrder(3)]
    public long? AgeSeconds { get; init; }

    /// <summary>How many Certification Authorities the current view holds.</summary>
    [JsonPropertyName("certificationAuthorities")]
    [JsonPropertyOrder(4)]
    public required int CertificationAuthorities { get; init; }

    /// <summary>How many Published Templates the current view makes Servable.</summary>
    [JsonPropertyName("publishedTemplates")]
    [JsonPropertyOrder(5)]
    public required int PublishedTemplates { get; init; }

    /// <summary>
    /// The Enrollment Identity as the directory named it when the view was read, which the Enroll
    /// permission is checked as: the machine account under the Application Pool Identity, the gMSA
    /// or domain user otherwise. Absent when the directory could not say and the process token
    /// stood in, which the Diagnostic Log explains, and until the directory has been read.
    /// </summary>
    [JsonPropertyName("enrollmentIdentity")]
    [JsonPropertyOrder(6)]
    public string? EnrollmentIdentity { get; init; }

    /// <summary>
    /// The SID of <see cref="EnrollmentIdentity"/>, by which its directory object was read: the
    /// identity the Enroll permission is checked as, which a name alone does not settle in a forest
    /// of several domains. Absent whenever <see cref="EnrollmentIdentity"/> is.
    /// </summary>
    [JsonPropertyName("enrollmentIdentitySid")]
    [JsonPropertyOrder(7)]
    public string? EnrollmentIdentitySid { get; init; }

    /// <summary>Why discovery is unhealthy or stale, or null when it is neither.</summary>
    [JsonPropertyName("detail")]
    [JsonPropertyOrder(8)]
    public string? Detail { get; init; }

    /// <summary>
    /// Every Published Template of the view being served, Servable or not, and for one that is not
    /// the defect that stops it and what to change. The one place that says why a Certificate
    /// Template is missing from the directory's profiles: a template that was never Servable has
    /// no Audit Event, since 4001 reports one that stopped being so. Empty until the directory has
    /// been read.
    /// </summary>
    [JsonPropertyName("certificateTemplates")]
    [JsonPropertyOrder(9)]
    public required IReadOnlyList<PublishedTemplateHealthDocument> CertificateTemplates { get; init; }

    /// <summary>
    /// Where every request that names no profile lands, one row per usage row and key class of the
    /// Servable templates. Absent when no template is Servable, which is already unhealthy.
    /// </summary>
    [JsonPropertyName("templateSelection")]
    [JsonPropertyOrder(10)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<TemplateSelectionRowDocument>? TemplateSelection { get; init; }

    /// <summary>
    /// What is wrong with the selection that does not stop the ACME Server serving: a tie, or no
    /// default row selecting anything. A warning never changes <see cref="Status"/>, nor the
    /// report's overall state. Absent when there is none.
    /// </summary>
    [JsonPropertyName("warnings")]
    [JsonPropertyOrder(11)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<CertificationAuthorityWarningDocument>? Warnings { get; init; }
}

/// <summary>One cell of the template selection table: a request that names no profile, and where it lands.</summary>
public sealed record TemplateSelectionRowDocument
{
    /// <summary>The extended key usages the request asks for, as OIDs: empty for "none, or Server Authentication".</summary>
    [JsonPropertyName("extendedKeyUsages")]
    [JsonPropertyOrder(1)]
    public required IReadOnlyList<string> ExtendedKeyUsages { get; init; }

    /// <summary>The class of keys, in the wording of the profile description, for example <c>ECDSA P-256</c> or <c>RSA of at least 3072 bits</c>.</summary>
    [JsonPropertyName("key")]
    [JsonPropertyOrder(2)]
    public required string Key { get; init; }

    /// <summary><c>selected</c>, <c>ambiguous</c> (a tie, which is refused) or <c>noMatch</c> (refused).</summary>
    [JsonPropertyName("outcome")]
    [JsonPropertyOrder(3)]
    public required string Outcome { get; init; }

    /// <summary>The template chosen, or the ones that tie; empty when refused with none.</summary>
    [JsonPropertyName("certificateTemplates")]
    [JsonPropertyOrder(4)]
    public required IReadOnlyList<string> CertificateTemplates { get; init; }

    /// <summary>Whether the second tier decided: the other of Server and Server and Client Authentication.</summary>
    [JsonPropertyName("fallback")]
    [JsonPropertyOrder(5)]
    public required bool Fallback { get; init; }
}

/// <summary>
/// One Published Template as the view holds it: served, or not served for a reason an administrator
/// can act on. It carries no health state of its own, and its being not Servable degrades nothing:
/// most Certificate Templates a Certification Authority publishes were never meant for ACME clients,
/// and a report that degraded on each of them would say nothing. Only all of them together being
/// not Servable is a state, and it is discovery's (ADR 0055).
/// </summary>
public sealed record PublishedTemplateHealthDocument
{
    /// <summary>The <c>cn</c> of the Certification Authority publishing the template.</summary>
    [JsonPropertyName("certificationAuthority")]
    [JsonPropertyOrder(1)]
    public required string CertificationAuthority { get; init; }

    /// <summary>The <c>cn</c> of the Certificate Template, which is the name of its Profile.</summary>
    [JsonPropertyName("certificateTemplate")]
    [JsonPropertyOrder(2)]
    public required string CertificateTemplate { get; init; }

    /// <summary>
    /// The <c>msPKI-Cert-Template-OID</c> of the Certificate Template, which identifies it
    /// (ADR 0063); empty when it carries none, or none that is an object identifier.
    /// </summary>
    [JsonPropertyName("certificateTemplateOid")]
    [JsonPropertyOrder(3)]
    public required string CertificateTemplateOid { get; init; }

    /// <summary>Whether the template is Servable, and so offered as a Profile.</summary>
    [JsonPropertyName("servable")]
    [JsonPropertyOrder(4)]
    public required bool Servable { get; init; }

    /// <summary>The defect that stops it, spelled as Audit Event 4001 spells its <c>Reason</c>; null when it is Servable.</summary>
    [JsonPropertyName("defect")]
    [JsonPropertyOrder(5)]
    public string? Defect { get; init; }

    /// <summary>What the defect means and what to change, in the words a client naming the template is given; null when it is Servable.</summary>
    [JsonPropertyName("detail")]
    [JsonPropertyOrder(6)]
    public string? Detail { get; init; }

    /// <summary>
    /// The Template Revision: the major version of the Certificate Template, which ADCS raises to
    /// say that certificates issued from earlier versions should be replaced.
    /// </summary>
    [JsonPropertyName("templateRevision")]
    [JsonPropertyOrder(7)]
    public required int TemplateRevision { get; init; }

    /// <summary>
    /// The validity period the template asks for, in whole seconds; the Certification Authority's own
    /// <c>ValidityPeriod</c> setting can shorten it. Absent when the directory holds no usable value.
    /// </summary>
    [JsonPropertyName("validityPeriodSeconds")]
    [JsonPropertyOrder(8)]
    public long? ValidityPeriodSeconds { get; init; }

    /// <summary>
    /// The Renewal Period, in whole seconds: how long before expiry the template says a certificate
    /// should be renewed. Absent when the directory holds no usable value.
    /// </summary>
    [JsonPropertyName("renewalPeriodSeconds")]
    [JsonPropertyOrder(9)]
    public long? RenewalPeriodSeconds { get; init; }
}

/// <summary>One Certification Authority as the connect-only probe last found it.</summary>
public sealed record CertificationAuthorityHealthDocument
{
    /// <summary>The <c>cn</c> of the Certification Authority.</summary>
    [JsonPropertyName("name")]
    [JsonPropertyOrder(1)]
    public required string Name { get; init; }

    /// <summary>
    /// Healthy when the last probe reached it; degraded when it did not, or before it has been probed.
    /// </summary>
    [JsonPropertyName("status")]
    [JsonPropertyOrder(2)]
    [JsonConverter(typeof(HealthStateConverter))]
    public required HealthState Status { get; init; }

    /// <summary>When it was last probed, or null when it has not been yet.</summary>
    [JsonPropertyName("probedAt")]
    [JsonPropertyOrder(3)]
    public string? ProbedAt { get; init; }

    /// <summary>Why it could not be reached, or that it has not been probed yet; null otherwise.</summary>
    [JsonPropertyName("detail")]
    [JsonPropertyOrder(4)]
    public string? Detail { get; init; }

    /// <summary>
    /// What is wrong with the Certification Authority that does not stop it serving, one entry per
    /// warning, and absent when there is none. A warning never changes <see cref="Status"/>, nor the
    /// report's overall state, nor any Published Template's servability.
    /// </summary>
    [JsonPropertyName("warnings")]
    [JsonPropertyOrder(5)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<CertificationAuthorityWarningDocument>? Warnings { get; init; }
}

/// <summary>
/// One warning on a Certification Authority: a fact about it that an administrator should know and
/// that is not a defect. The names are as stable as the defects' are, and monitoring may match on them.
/// </summary>
public sealed record CertificationAuthorityWarningDocument
{
    /// <summary>The stable name of the warning, for example <c>IssuingCertificationAuthorityIsRoot</c>.</summary>
    [JsonPropertyName("warning")]
    [JsonPropertyOrder(1)]
    public required string Warning { get; init; }

    /// <summary>What it means and what to change.</summary>
    [JsonPropertyName("detail")]
    [JsonPropertyOrder(2)]
    public required string Detail { get; init; }
}

/// <summary>
/// One logging sink, as its last real write went. Never a probe write: a probe would pollute the
/// log it is checking, and prove only that a probe can be written.
/// </summary>
public sealed record SinkHealthDocument
{
    /// <summary>
    /// Degraded while the last write has failed, or for the Diagnostic Log while its directory cannot
    /// be written to; healthy otherwise, before any write included.
    /// </summary>
    [JsonPropertyName("status")]
    [JsonPropertyOrder(1)]
    [JsonConverter(typeof(HealthStateConverter))]
    public required HealthState Status { get; init; }

    /// <summary>When a write last succeeded, or null when none has.</summary>
    [JsonPropertyName("lastSucceededAt")]
    [JsonPropertyOrder(2)]
    public string? LastSucceededAt { get; init; }

    /// <summary>When a write last failed, or null when none has.</summary>
    [JsonPropertyName("lastFailedAt")]
    [JsonPropertyOrder(3)]
    public string? LastFailedAt { get; init; }

    /// <summary>Why the sink is degraded, or that nothing has been written through it yet; null otherwise.</summary>
    [JsonPropertyName("detail")]
    [JsonPropertyOrder(4)]
    public string? Detail { get; init; }
}

/// <summary>
/// How full the audit channel is and how far back it still reaches. Nothing else warns that it is
/// wrapping: once it is full and overwriting, the oldest Audit Events are gone and no notification
/// reaches the collector that anything was lost.
/// </summary>
public sealed record AuditChannelHealthDocument
{
    /// <summary>
    /// Degraded when the channel cannot be read, or is full and reaches back less far than it is
    /// expected to.
    /// </summary>
    [JsonPropertyName("status")]
    [JsonPropertyOrder(1)]
    [JsonConverter(typeof(HealthStateConverter))]
    public required HealthState Status { get; init; }

    /// <summary>When the oldest Audit Event still in the channel was written, or null when it holds none.</summary>
    [JsonPropertyName("oldestEventAt")]
    [JsonPropertyOrder(2)]
    public string? OldestEventAt { get; init; }

    /// <summary>How far back the channel reaches, in seconds: the age of its oldest Audit Event.</summary>
    [JsonPropertyName("retentionSeconds")]
    [JsonPropertyOrder(3)]
    public long? RetentionSeconds { get; init; }

    /// <summary>How far back it is configured to be expected to reach.</summary>
    [JsonPropertyName("minimumRetentionSeconds")]
    [JsonPropertyOrder(4)]
    public required long MinimumRetentionSeconds { get; init; }

    /// <summary>What the channel occupies on disk, and what it may occupy before it overwrites.</summary>
    [JsonPropertyName("usedBytes")]
    [JsonPropertyOrder(5)]
    public long? UsedBytes { get; init; }

    /// <summary>What the channel may occupy before it overwrites its oldest events.</summary>
    [JsonPropertyName("maximumBytes")]
    [JsonPropertyOrder(6)]
    public long? MaximumBytes { get; init; }

    /// <summary>What is wrong, or that the channel holds no Audit Events yet; null otherwise.</summary>
    [JsonPropertyName("detail")]
    [JsonPropertyOrder(7)]
    public string? Detail { get; init; }
}

/// <summary>
/// Whether Admin Events reach the <c>TameMyCerts-ACME/Admin</c> channel: the one sink nothing else
/// can report on, since an Admin Event saying the channel is unusable could not be written to it.
/// </summary>
public sealed record AdminChannelHealthDocument
{
    /// <summary>
    /// Degraded when the channel is not registered or not enabled, or the last Admin Event written to
    /// it failed; healthy otherwise, before any write included.
    /// </summary>
    [JsonPropertyName("status")]
    [JsonPropertyOrder(1)]
    [JsonConverter(typeof(HealthStateConverter))]
    public required HealthState Status { get; init; }

    /// <summary>How many Admin Event writes have failed since the ACME Server started.</summary>
    [JsonPropertyName("failedWrites")]
    [JsonPropertyOrder(2)]
    public required long FailedWrites { get; init; }

    /// <summary>Why the channel is degraded; null otherwise.</summary>
    [JsonPropertyName("detail")]
    [JsonPropertyOrder(3)]
    public string? Detail { get; init; }
}

/// <summary>
/// What a public caller is told: that the process is up, and nothing else. Which Certification
/// Authorities are unreachable, how full the database is and how stale the directory view has gone
/// are all in the readiness report, which anonymous callers do not get.
/// </summary>
public sealed record LivenessDocument
{
    /// <summary>The one answer there is.</summary>
    public static LivenessDocument Up { get; } = new();

    /// <summary>Always <c>up</c>: a process that can answer is running.</summary>
    [JsonPropertyName("status")]
    public string Status => "up";
}

/// <summary>
/// Revocation on this host: healthy while it is off, and while it is on and the AD CS administration
/// library loads; degraded while it is on and the library cannot be loaded, and before the first
/// check. Never unhealthy: issuance does not use the library (ADR 0015, ADR 0028).
/// </summary>
public sealed record RevocationHealthDocument
{
    /// <summary>Healthy, or degraded while revocation is enabled and this host cannot revoke.</summary>
    [JsonPropertyName("status")]
    [JsonPropertyOrder(1)]
    [JsonConverter(typeof(HealthStateConverter))]
    public required HealthState Status { get; init; }

    /// <summary>Whether <c>Acme:Revocation:Enabled</c> is on.</summary>
    [JsonPropertyName("enabled")]
    [JsonPropertyOrder(2)]
    public required bool Enabled { get; init; }

    /// <summary>When the administration library was last tried; absent while revocation is off and before the first check.</summary>
    [JsonPropertyName("checkedAt")]
    [JsonPropertyOrder(3)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? CheckedAt { get; init; }

    /// <summary>What it means and what to do, present while degraded.</summary>
    [JsonPropertyName("detail")]
    [JsonPropertyOrder(4)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Detail { get; init; }
}
