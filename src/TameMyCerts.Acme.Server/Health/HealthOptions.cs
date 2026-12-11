namespace TameMyCerts.Acme.Server.Health;

/// <summary>
/// The thresholds the readiness report judges against, how often the Certification Authorities
/// are probed, and who besides this host may read the report.
/// </summary>
/// <remarks>
/// None of these change what the ACME Server does — only what it says about itself, and to whom.
/// They are configuration because the right answer is the deployment's: how long a directory
/// outage may pass unremarked, how far back the audit trail on this host is expected to reach,
/// and where its monitoring system calls from.
/// </remarks>
public sealed class HealthOptions
{
    /// <summary>The configuration section these options are bound from.</summary>
    public const string SectionName = "Acme:Health";

    /// <summary>
    /// How old the last known good view of Active Directory may be before readiness calls
    /// discovery stale. Three refresh intervals, so that a single missed refresh is not an alert
    /// and a domain controller outage is.
    /// </summary>
    public TimeSpan DiscoveryStalenessThreshold { get; set; } = TimeSpan.FromMinutes(15);

    /// <summary>
    /// Whether a view of Active Directory read <paramref name="age"/> ago is stale: older than
    /// <see cref="DiscoveryStalenessThreshold"/>, to the tick, or never read at all. The one rule
    /// the Readiness Report and the Admin Events judge discovery by, so that the two never disagree.
    /// </summary>
    /// <param name="age">
    /// How long ago the current view was read, measured on the monotonic clock so that a clock set
    /// back does not hide a stale view; null until the first success.
    /// </param>
    /// <returns>True when the view is stale or there is none.</returns>
    public bool IsDiscoveryStale(TimeSpan? age) =>
        age is not TimeSpan readAgo || readAgo > DiscoveryStalenessThreshold;

    /// <summary>
    /// How far back the audit channel is expected to reach. An oldest event younger than this
    /// means the channel is wrapping faster than that — it is too small for the rate Audit Events
    /// are being written at, and the oldest are being discarded with nothing said to anyone.
    /// </summary>
    public TimeSpan AuditChannelMinimumRetention { get; set; } = TimeSpan.FromDays(7);

    /// <summary>
    /// How often each Certification Authority is reached with the connect-only probe. The
    /// background cycle runs more often than that answer changes, so the probe keeps a schedule
    /// of its own rather than connecting to every Certification Authority every cycle.
    /// </summary>
    public TimeSpan CertificationAuthorityProbeInterval { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>
    /// How long before a Request Agent Certificate expires readiness starts reporting it. Long
    /// enough to enrol a replacement and have its private key permissions sorted out, which is a
    /// change at the Certification Authority rather than on this host (ADR 0042).
    /// </summary>
    public TimeSpan RequestAgentCertificateExpiryWarning { get; set; } = TimeSpan.FromDays(14);

    /// <summary>
    /// The CIDR ranges whose callers are served the readiness report in addition to callers on
    /// this host, who always are. Missing or empty, the report is served to this host only.
    /// </summary>
    /// <remarks>
    /// Judged against the address the request's connection comes from, never the Client Address a
    /// Trusted Proxy names: a request carrying a forwarding header (<see cref="HealthEndpoints.ForwardingHeaders"/>) is refused the report whoever
    /// sent it, from this host and from these ranges alike. A JSON array without a default of its own, for
    /// the reason <c>Acme:Validation</c> gives: the binder appends an array to a default one.
    /// </remarks>
    public string[]? PermittedReadinessCallers { get; set; }
}
