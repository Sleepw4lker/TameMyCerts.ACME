using TameMyCerts.Acme.Domain.Auditing;

namespace TameMyCerts.Acme.Domain.Administration;

/// <summary>
/// The Admin Event scheme: every Admin Event the ACME Server writes, with its permanent identifier,
/// name, level and payload, and the factory that builds it.
/// </summary>
/// <remarks>
/// <para>
/// What is here is derived from the admission rule in ADR 0009: a condition an administrator must
/// act on, either of the ACME Server's environment or a client-side failure that persists and so
/// threatens a certificate's continuity; never one a single request, a single attempt or an
/// anonymous caller can raise. It is written when it begins and when it clears.
/// </para>
/// <para>
/// Identifiers are 6000 to 6999, in blocks of a hundred per area, so that an administrator reading
/// one knows the area before consulting anything (ADR 0023). Like the Audit Events' they are
/// append-only and permanent: never reused, never given another meaning; a payload change bumps
/// the version the provider declares; a retired event stays here, marked as no longer written.
/// <c>docs/operations/admin-events.md</c> lists every one, and a test holds this class, the
/// provider and the chapter together.
/// </para>
/// </remarks>
public static class AdminEvents
{
    /// <summary>The first identifier of the Admin Event range.</summary>
    public const int FirstId = 6000;

    /// <summary>The last identifier of the Admin Event range.</summary>
    public const int LastId = 6999;

    /// <summary>The size of an area's block: identifiers of one area share the hundreds digit.</summary>
    public const int AreaBlockSize = 100;

    /// <summary>The first identifier of the Certification Authority area.</summary>
    public const int CertificationAuthorityArea = 6000;

    /// <summary>The first identifier of the Active Directory and discovery area.</summary>
    public const int ActiveDirectoryArea = 6100;

    /// <summary>The first identifier of the database area.</summary>
    public const int DatabaseArea = 6200;

    /// <summary>The first identifier of the configuration and startup area.</summary>
    public const int ConfigurationAndStartupArea = 6300;

    /// <summary>The first identifier of the Validation area.</summary>
    public const int ValidationArea = 6400;

    /// <summary>The first identifier of the area of the ACME Server's own sinks and certificates.</summary>
    public const int SinksAndCertificatesArea = 6500;

    /// <summary>The first identifier of the area of certificates and clients.</summary>
    public const int CertificatesAndClientsArea = 6600;

    /// <summary>The areas, by their first identifier, in order.</summary>
    public static IReadOnlyList<int> Areas { get; } =
    [
        CertificationAuthorityArea,
        ActiveDirectoryArea,
        DatabaseArea,
        ConfigurationAndStartupArea,
        ValidationArea,
        SinksAndCertificatesArea,
        CertificatesAndClientsArea,
    ];

    // Certification Authorities.

    /// <summary>Event 6001: a Certification Authority cannot be reached (Audit Event 5005).</summary>
    public static readonly AdminEventDefinition CertificationAuthorityCannotBeReached = new(
        CertificationAuthorityArea + 1,
        nameof(CertificationAuthorityCannotBeReached),
        AdminEventLevel.Warning,
        [AdminFieldNames.CertificationAuthority, AdminFieldNames.Reason]);

    /// <summary>Event 6002: the Certification Authority of 6001 can be reached again (Audit Event 5006).</summary>
    public static readonly AdminEventDefinition CertificationAuthorityCanBeReached = new(
        CertificationAuthorityArea + 2,
        nameof(CertificationAuthorityCanBeReached),
        AdminEventLevel.Information,
        [AdminFieldNames.CertificationAuthority]);

    /// <summary>Event 6003: every Certification Authority serving a Certificate Template is unreachable, so it cannot be issued from.</summary>
    public static readonly AdminEventDefinition CertificateTemplateUnreachable = new(
        CertificationAuthorityArea + 3,
        nameof(CertificateTemplateUnreachable),
        AdminEventLevel.Error,
        [AdminFieldNames.CertificateTemplate, AdminFieldNames.CertificationAuthorities]);

    /// <summary>Event 6004: a Certificate Template of 6003 has a reachable Certification Authority again.</summary>
    public static readonly AdminEventDefinition CertificateTemplateReachable = new(
        CertificationAuthorityArea + 4,
        nameof(CertificateTemplateReachable),
        AdminEventLevel.Information,
        [AdminFieldNames.CertificateTemplate]);

    /// <summary>Event 6005: the path revocation takes to a Certification Authority, TCP port 445, is blocked (Audit Event 5007).</summary>
    public static readonly AdminEventDefinition RevocationPathBlocked = new(
        CertificationAuthorityArea + 5,
        nameof(RevocationPathBlocked),
        AdminEventLevel.Warning,
        [AdminFieldNames.CertificationAuthority, AdminFieldNames.Reason]);

    /// <summary>Event 6006: the Enrollment Identity lacks Issue and Manage Certificates at a Certification Authority (Audit Event 5009).</summary>
    public static readonly AdminEventDefinition RevocationPermissionMissing = new(
        CertificationAuthorityArea + 6,
        nameof(RevocationPermissionMissing),
        AdminEventLevel.Warning,
        [AdminFieldNames.CertificationAuthority, AdminFieldNames.Reason]);

    /// <summary>Event 6007: revocation at the Certification Authority of 6005 or 6006 works again (Audit Event 5008).</summary>
    public static readonly AdminEventDefinition RevocationUsable = new(
        CertificationAuthorityArea + 7,
        nameof(RevocationUsable),
        AdminEventLevel.Information,
        [AdminFieldNames.CertificationAuthority]);

    /// <summary>Event 6008: a Certification Authority does not let the Enrollment Identity request certificates.</summary>
    public static readonly AdminEventDefinition CertificationAuthorityRefusesRequests = new(
        CertificationAuthorityArea + 8,
        nameof(CertificationAuthorityRefusesRequests),
        AdminEventLevel.Warning,
        [AdminFieldNames.CertificationAuthority, AdminFieldNames.Reason]);

    /// <summary>Event 6009: the Certification Authority of 6008 lets the Enrollment Identity request certificates again.</summary>
    public static readonly AdminEventDefinition CertificationAuthorityAcceptsRequests = new(
        CertificationAuthorityArea + 9,
        nameof(CertificationAuthorityAcceptsRequests),
        AdminEventLevel.Information,
        [AdminFieldNames.CertificationAuthority]);

    /// <summary>
    /// Event 6010: a Certification Authority's own certificate expires before a Servable Certificate
    /// Template's validity period plus its Renewal Period, so its certificates come out shortened.
    /// </summary>
    public static readonly AdminEventDefinition CertificatesShortenedByCertificationAuthorityExpiry = new(
        CertificationAuthorityArea + 10,
        nameof(CertificatesShortenedByCertificationAuthorityExpiry),
        AdminEventLevel.Warning,
        [AdminFieldNames.CertificationAuthority, AdminFieldNames.CertificateTemplate, AdminFieldNames.ExpiresAt]);

    /// <summary>Event 6011: the condition of 6010 has ended.</summary>
    public static readonly AdminEventDefinition CertificatesNoLongerShortened = new(
        CertificationAuthorityArea + 11,
        nameof(CertificatesNoLongerShortened),
        AdminEventLevel.Information,
        [AdminFieldNames.CertificationAuthority, AdminFieldNames.CertificateTemplate]);

    /// <summary>Event 6012: a Certification Authority issuing to ACME clients is a root.</summary>
    public static readonly AdminEventDefinition IssuingCertificationAuthorityIsRoot = new(
        CertificationAuthorityArea + 12,
        nameof(IssuingCertificationAuthorityIsRoot),
        AdminEventLevel.Warning,
        [AdminFieldNames.CertificationAuthority]);

    /// <summary>Event 6013: the condition of 6012 has ended.</summary>
    public static readonly AdminEventDefinition IssuingCertificationAuthorityNoLongerRoot = new(
        CertificationAuthorityArea + 13,
        nameof(IssuingCertificationAuthorityNoLongerRoot),
        AdminEventLevel.Information,
        [AdminFieldNames.CertificationAuthority]);

    /// <summary>Event 6014: AD CS enumerates two Certification Authorities under one sanitized name, so neither is addressed by it.</summary>
    public static readonly AdminEventDefinition CertificationAuthorityNameShared = new(
        CertificationAuthorityArea + 14,
        nameof(CertificationAuthorityNameShared),
        AdminEventLevel.Warning,
        [AdminFieldNames.Name, AdminFieldNames.CertificationAuthorities]);

    /// <summary>Event 6015: the name of 6014 is no longer shared.</summary>
    public static readonly AdminEventDefinition CertificationAuthorityNameNoLongerShared = new(
        CertificationAuthorityArea + 15,
        nameof(CertificationAuthorityNameNoLongerShared),
        AdminEventLevel.Information,
        [AdminFieldNames.Name]);

    /// <summary>
    /// Event 6016: a certificate exists at a Certification Authority that must be revoked or found by
    /// hand. One per certificate, not a condition, and capped per Certification Authority
    /// (<see cref="ManualCertificateActionsPerWindow"/>).
    /// </summary>
    public static readonly AdminEventDefinition CertificateRequiresManualAction = new(
        CertificationAuthorityArea + 16,
        nameof(CertificateRequiresManualAction),
        AdminEventLevel.Error,
        [
            AdminFieldNames.CertificationAuthority,
            AdminFieldNames.CertificateSerialNumber,
            AdminFieldNames.RequestId,
            AdminFieldNames.OrderId,
            AdminFieldNames.Cause,
            AdminFieldNames.RevocationOutcome,
            AdminFieldNames.Command,
        ]);

    /// <summary>Event 6017: more certificates of one Certification Authority required action by hand in an hour than 6016 is written for.</summary>
    public static readonly AdminEventDefinition CertificatesRequiringManualActionSuppressed = new(
        CertificationAuthorityArea + 17,
        nameof(CertificatesRequiringManualActionSuppressed),
        AdminEventLevel.Error,
        [AdminFieldNames.CertificationAuthority, AdminFieldNames.Count, AdminFieldNames.Until]);

    /// <summary>
    /// Event 6060: a call to a Certification Authority has been in flight for longer than
    /// <c>CertificationAuthorityHangMonitor.HungAfter</c>: the Certification Authority is hung, not busy.
    /// </summary>
    public static readonly AdminEventDefinition CertificationAuthorityCallHung = new(
        CertificationAuthorityArea + 60,
        nameof(CertificationAuthorityCallHung),
        AdminEventLevel.Warning,
        [AdminFieldNames.CertificationAuthority, AdminFieldNames.HungCalls, AdminFieldNames.CallsInFlight]);

    /// <summary>Event 6061: no call to the Certification Authority is hung any more; 6060 has cleared.</summary>
    public static readonly AdminEventDefinition CertificationAuthorityCallsAnswered = new(
        CertificationAuthorityArea + 61,
        nameof(CertificationAuthorityCallsAnswered),
        AdminEventLevel.Information,
        [AdminFieldNames.CertificationAuthority, AdminFieldNames.CallsInFlight]);

    /// <summary>
    /// Event 6062: a Certification Authority denies requests from one Certificate Template with one
    /// disposition for many Accounts, or with a disposition no client can cause.
    /// </summary>
    public static readonly AdminEventDefinition CertificationAuthorityDenyingRequests = new(
        CertificationAuthorityArea + 62,
        nameof(CertificationAuthorityDenyingRequests),
        AdminEventLevel.Warning,
        [
            AdminFieldNames.CertificationAuthority,
            AdminFieldNames.CertificateTemplate,
            AdminFieldNames.HResult,
            AdminFieldNames.DispositionMessage,
            AdminFieldNames.Denials,
            AdminFieldNames.Accounts,
        ]);

    /// <summary>Event 6063: the denials 6062 counted have subsided; it has cleared.</summary>
    public static readonly AdminEventDefinition CertificationAuthorityDenialsSubsided = new(
        CertificationAuthorityArea + 63,
        nameof(CertificationAuthorityDenialsSubsided),
        AdminEventLevel.Information,
        [AdminFieldNames.CertificationAuthority, AdminFieldNames.CertificateTemplate, AdminFieldNames.HResult]);

    /// <summary>Event 6064: a Certification Authority held a request from a Servable template for manager approval.</summary>
    public static readonly AdminEventDefinition CertificationAuthorityHeldRequestPending = UnexpectedAnswer(64, nameof(CertificationAuthorityHeldRequestPending), AdminEventLevel.Error);

    /// <summary>Event 6065: a Certification Authority failed a request from a Servable template.</summary>
    public static readonly AdminEventDefinition CertificationAuthorityFailedRequest = UnexpectedAnswer(65, nameof(CertificationAuthorityFailedRequest), AdminEventLevel.Error);

    /// <summary>Event 6066: a certificate a Certification Authority issued could not be read.</summary>
    public static readonly AdminEventDefinition CertificationAuthorityCertificateUnreadable = UnexpectedAnswer(66, nameof(CertificationAuthorityCertificateUnreadable), AdminEventLevel.Error);

    /// <summary>
    /// Event 6067: the certificate a Certification Authority holds under a request is not the one
    /// the Issuance Record says it issued.
    /// </summary>
    public static readonly AdminEventDefinition CertificationAuthorityHeldCertificateDiffers = UnexpectedAnswer(67, nameof(CertificationAuthorityHeldCertificateDiffers), AdminEventLevel.Error);

    /// <summary>Event 6068: a Certification Authority refused the Request Agent Signature on a submission.</summary>
    public static readonly AdminEventDefinition RequestAgentSignatureRefused = UnexpectedAnswer(68, nameof(RequestAgentSignatureRefused), AdminEventLevel.Warning);

    /// <summary>Event 6069: an answer 6064 to 6068 reported has not come again for a day; it has cleared.</summary>
    public static readonly AdminEventDefinition CertificationAuthorityAnswerCleared = new(
        CertificationAuthorityArea + 69,
        nameof(CertificationAuthorityAnswerCleared),
        AdminEventLevel.Information,
        [
            AdminFieldNames.CertificationAuthority,
            AdminFieldNames.CertificateTemplate,
            AdminFieldNames.ClearedEventId,
            AdminFieldNames.Occurrences,
        ]);

    // Active Directory and discovery.

    /// <summary>Event 6101: Active Directory cannot be read; the last known good view is served.</summary>
    public static readonly AdminEventDefinition ActiveDirectoryUnreadable = new(
        ActiveDirectoryArea + 1,
        nameof(ActiveDirectoryUnreadable),
        AdminEventLevel.Warning,
        [AdminFieldNames.Reason, AdminFieldNames.LastRefreshedAt]);

    /// <summary>
    /// Event 6102: Active Directory has not been read for longer than the discovery staleness
    /// threshold, or never: 6101 escalated.
    /// </summary>
    public static readonly AdminEventDefinition ActiveDirectoryUnreadableTooLong = new(
        ActiveDirectoryArea + 2,
        nameof(ActiveDirectoryUnreadableTooLong),
        AdminEventLevel.Error,
        [AdminFieldNames.Reason, AdminFieldNames.LastRefreshedAt]);

    /// <summary>Event 6103: Active Directory was read again after 6101 or 6102.</summary>
    public static readonly AdminEventDefinition ActiveDirectoryReadable = new(
        ActiveDirectoryArea + 3,
        nameof(ActiveDirectoryReadable),
        AdminEventLevel.Information,
        []);

    /// <summary>Event 6104: the directory cannot say who the ACME Server is bound as, so the process token stands in for the Enroll check.</summary>
    public static readonly AdminEventDefinition EnrollmentIdentityUnresolved = new(
        ActiveDirectoryArea + 4,
        nameof(EnrollmentIdentityUnresolved),
        AdminEventLevel.Warning,
        [AdminFieldNames.Reason]);

    /// <summary>Event 6105: the Enrollment Identity of 6104 is resolved again.</summary>
    public static readonly AdminEventDefinition EnrollmentIdentityResolved = new(
        ActiveDirectoryArea + 5,
        nameof(EnrollmentIdentityResolved),
        AdminEventLevel.Information,
        []);

    /// <summary>Event 6106: no Certificate Template is Servable, so the directory offers no Profile and is refused.</summary>
    public static readonly AdminEventDefinition NoCertificateTemplateServable = new(
        ActiveDirectoryArea + 6,
        nameof(NoCertificateTemplateServable),
        AdminEventLevel.Error,
        []);

    /// <summary>Event 6107: no Certificate Template is chosen for a request that names no Profile and asks for Server Authentication.</summary>
    public static readonly AdminEventDefinition NoDefaultCertificateTemplate = new(
        ActiveDirectoryArea + 7,
        nameof(NoDefaultCertificateTemplate),
        AdminEventLevel.Warning,
        []);

    /// <summary>Event 6108: two or more Certificate Templates tie for a request that names no Profile and asks for Server Authentication.</summary>
    public static readonly AdminEventDefinition DefaultCertificateTemplateAmbiguous = new(
        ActiveDirectoryArea + 8,
        nameof(DefaultCertificateTemplateAmbiguous),
        AdminEventLevel.Warning,
        [AdminFieldNames.CertificateTemplates]);

    /// <summary>Event 6109: the condition of 6106, 6107 or 6108 has ended: a default Certificate Template is chosen.</summary>
    public static readonly AdminEventDefinition DefaultCertificateTemplateSelected = new(
        ActiveDirectoryArea + 9,
        nameof(DefaultCertificateTemplateSelected),
        AdminEventLevel.Information,
        []);

    /// <summary>Event 6110: a Published Template that was Servable stopped being Servable (Audit Event 4001).</summary>
    public static readonly AdminEventDefinition PublishedTemplateNoLongerServable = new(
        ActiveDirectoryArea + 10,
        nameof(PublishedTemplateNoLongerServable),
        AdminEventLevel.Warning,
        [AdminFieldNames.CertificationAuthority, AdminFieldNames.CertificateTemplate, AdminFieldNames.Reason]);

    /// <summary>Event 6111: the Published Template of 6110 is Servable again, or no longer published (Audit Event 4000).</summary>
    public static readonly AdminEventDefinition PublishedTemplateServableAgain = new(
        ActiveDirectoryArea + 11,
        nameof(PublishedTemplateServableAgain),
        AdminEventLevel.Information,
        [AdminFieldNames.CertificationAuthority, AdminFieldNames.CertificateTemplate]);

    /// <summary>
    /// Event 6112: two or more Certificate Templates tie for a request that names no Profile and asks
    /// for usages other than the default rows' with one kind of key, so such a request is refused.
    /// </summary>
    public static readonly AdminEventDefinition TemplateSelectionAmbiguous = new(
        ActiveDirectoryArea + 12,
        nameof(TemplateSelectionAmbiguous),
        AdminEventLevel.Warning,
        [AdminFieldNames.ExtendedKeyUsages, AdminFieldNames.Keys, AdminFieldNames.CertificateTemplates]);

    /// <summary>Event 6113: the request of 6112 no longer ties.</summary>
    public static readonly AdminEventDefinition TemplateSelectionResolved = new(
        ActiveDirectoryArea + 13,
        nameof(TemplateSelectionResolved),
        AdminEventLevel.Information,
        [AdminFieldNames.ExtendedKeyUsages, AdminFieldNames.Keys]);

    /// <summary>
    /// Event 6114: a Servable Certificate Template no longer accepts the keys unexpired certificates
    /// issued from it were issued for, as their Issuance Records keep them (ADR 0012).
    /// </summary>
    public static readonly AdminEventDefinition TemplateNoLongerAcceptsIssuedKeys = new(
        ActiveDirectoryArea + 14,
        nameof(TemplateNoLongerAcceptsIssuedKeys),
        AdminEventLevel.Warning,
        [AdminFieldNames.CertificateTemplate, AdminFieldNames.Keys, AdminFieldNames.CertificateCount, AdminFieldNames.Accounts]);

    /// <summary>
    /// Event 6115: the template of 6114 accepts those keys again, is no longer Servable, or no
    /// unexpired certificate issued from it holds one it refuses.
    /// </summary>
    public static readonly AdminEventDefinition TemplateAcceptsIssuedKeys = new(
        ActiveDirectoryArea + 15,
        nameof(TemplateAcceptsIssuedKeys),
        AdminEventLevel.Information,
        [AdminFieldNames.CertificateTemplate]);

    // The database.

    /// <summary>
    /// Event 6120: the discovery cycle has completed no probe round for longer than three probe
    /// intervals plus three call deadlines, as the background cycle's watchdog measures it.
    /// </summary>
    public static readonly AdminEventDefinition DiscoveryCycleStalled = new(
        ActiveDirectoryArea + 20,
        nameof(DiscoveryCycleStalled),
        AdminEventLevel.Error,
        [AdminFieldNames.ThresholdSeconds]);

    /// <summary>Event 6121: the discovery cycle has completed a probe round again.</summary>
    public static readonly AdminEventDefinition DiscoveryCycleResumed = new(
        ActiveDirectoryArea + 21,
        nameof(DiscoveryCycleResumed),
        AdminEventLevel.Information,
        []);

    /// <summary>Event 6201: the database cannot be reached (Audit Event 5011).</summary>
    public static readonly AdminEventDefinition DatabaseCannotBeReached = new(
        DatabaseArea + 1,
        nameof(DatabaseCannotBeReached),
        AdminEventLevel.Error,
        [AdminFieldNames.Reason]);

    /// <summary>Event 6202: the database can be reached again (Audit Event 5012).</summary>
    public static readonly AdminEventDefinition DatabaseCanBeReached = new(
        DatabaseArea + 2,
        nameof(DatabaseCanBeReached),
        AdminEventLevel.Information,
        []);

    /// <summary>Event 6203: the database is past the warning fraction of its size limit (Audit Event 5002).</summary>
    public static readonly AdminEventDefinition DatabaseNearSizeLimit = new(
        DatabaseArea + 3,
        nameof(DatabaseNearSizeLimit),
        AdminEventLevel.Warning,
        [AdminFieldNames.UsedBytes, AdminFieldNames.LimitBytes, AdminFieldNames.Percentage]);

    /// <summary>Event 6204: the database is at its size limit, and Order and Account creation are refused (Audit Event 5003).</summary>
    public static readonly AdminEventDefinition DatabaseAtSizeLimit = new(
        DatabaseArea + 4,
        nameof(DatabaseAtSizeLimit),
        AdminEventLevel.Error,
        [AdminFieldNames.UsedBytes, AdminFieldNames.LimitBytes, AdminFieldNames.Percentage]);

    /// <summary>Event 6205: the database is back below the warning fraction after 6203 or 6204.</summary>
    public static readonly AdminEventDefinition DatabaseBelowSizeThreshold = new(
        DatabaseArea + 5,
        nameof(DatabaseBelowSizeThreshold),
        AdminEventLevel.Information,
        [AdminFieldNames.UsedBytes, AdminFieldNames.LimitBytes, AdminFieldNames.Percentage]);

    /// <summary>
    /// Event 6206: requests, Validation attempts or background work have kept failing on a busy
    /// database (deadlocks, lock or command timeouts, a full connection pool) for minutes.
    /// </summary>
    public static readonly AdminEventDefinition DatabaseBusy = new(
        DatabaseArea + 6,
        nameof(DatabaseBusy),
        AdminEventLevel.Warning,
        [AdminFieldNames.Occurrences, AdminFieldNames.Reason]);

    /// <summary>Event 6207: a minute has passed without a failure on a busy database after 6206.</summary>
    public static readonly AdminEventDefinition DatabaseNoLongerBusy = new(
        DatabaseArea + 7,
        nameof(DatabaseNoLongerBusy),
        AdminEventLevel.Information,
        [AdminFieldNames.Occurrences]);

    // Configuration and startup.

    /// <summary>Event 6301: a reload of a settings section was rejected, and its previous values are in force (Audit Event 4003).</summary>
    public static readonly AdminEventDefinition SettingsReloadRejected = new(
        ConfigurationAndStartupArea + 1,
        nameof(SettingsReloadRejected),
        AdminEventLevel.Error,
        [AdminFieldNames.Section, AdminFieldNames.Failures]);

    /// <summary>Event 6302: the rejection of 6301 no longer stands.</summary>
    public static readonly AdminEventDefinition SettingsReloadRejectionEnded = new(
        ConfigurationAndStartupArea + 2,
        nameof(SettingsReloadRejectionEnded),
        AdminEventLevel.Information,
        [AdminFieldNames.Section]);

    /// <summary>Event 6303: the ACME Server refused to start. One-off: the process ends with it.</summary>
    public static readonly AdminEventDefinition ServiceStartRefused = new(
        ConfigurationAndStartupArea + 3,
        nameof(ServiceStartRefused),
        AdminEventLevel.Error,
        [AdminFieldNames.Cause, AdminFieldNames.Reason]);

    /// <summary>
    /// Event 6390: a request arrived over TLS 1.0 or 1.1, so the HTTPS binding accepted a legacy
    /// handshake. Once per process start.
    /// </summary>
    public static readonly AdminEventDefinition LegacyTlsNegotiated = new(
        ConfigurationAndStartupArea + 90,
        nameof(LegacyTlsNegotiated),
        AdminEventLevel.Warning,
        [AdminFieldNames.Protocol]);

    /// <summary>
    /// Event 6391: no address of the Active Directory domain's name servers is a Query Target, so
    /// <c>dns-01</c> fails for every zone they serve.
    /// </summary>
    public static readonly AdminEventDefinition QueryTargetsExcludeDomainNameServers = new(
        ConfigurationAndStartupArea + 91,
        nameof(QueryTargetsExcludeDomainNameServers),
        AdminEventLevel.Warning,
        [AdminFieldNames.DomainName, AdminFieldNames.NameServers, AdminFieldNames.Addresses]);

    /// <summary>Event 6392: an address of the domain's name servers of 6391 is a Query Target again.</summary>
    public static readonly AdminEventDefinition QueryTargetsIncludeDomainNameServers = new(
        ConfigurationAndStartupArea + 92,
        nameof(QueryTargetsIncludeDomainNameServers),
        AdminEventLevel.Information,
        [AdminFieldNames.DomainName]);

    /// <summary>
    /// Event 6393: revocation is enabled, and the AD CS administration library (<c>certadm.dll</c>)
    /// cannot be loaded on this host, so no certificate can be revoked (ADR 0015).
    /// </summary>
    public static readonly AdminEventDefinition AdministrationLibraryNotLoaded = new(
        ConfigurationAndStartupArea + 93,
        nameof(AdministrationLibraryNotLoaded),
        AdminEventLevel.Warning,
        [AdminFieldNames.Reason]);

    /// <summary>
    /// Event 6394: the condition of 6393 has ended, for the resolution it names: the library loads,
    /// or revocation was turned off.
    /// </summary>
    public static readonly AdminEventDefinition AdministrationLibraryNotLoadedCleared = new(
        ConfigurationAndStartupArea + 94,
        nameof(AdministrationLibraryNotLoadedCleared),
        AdminEventLevel.Information,
        [AdminFieldNames.Resolution]);

    // Validation.

    /// <summary>
    /// Event 6420: Challenges have been due for longer than the sum of the retry delays plus the
    /// background interval, so the Validation engine is not attempting them.
    /// </summary>
    public static readonly AdminEventDefinition ValidationChallengesOverdue = new(
        ValidationArea + 20,
        nameof(ValidationChallengesOverdue),
        AdminEventLevel.Error,
        [AdminFieldNames.OverdueChallenges, AdminFieldNames.ThresholdSeconds]);

    /// <summary>
    /// Event 6421: the Validation queue could not be read for longer than the same threshold, so no
    /// Challenge is being attempted.
    /// </summary>
    public static readonly AdminEventDefinition ValidationQueueUnreadable = new(
        ValidationArea + 21,
        nameof(ValidationQueueUnreadable),
        AdminEventLevel.Error,
        [AdminFieldNames.Reason, AdminFieldNames.ThresholdSeconds]);

    /// <summary>Event 6422: the Validation engine is attempting Challenges in time again.</summary>
    public static readonly AdminEventDefinition ValidationResumed = new(
        ValidationArea + 22,
        nameof(ValidationResumed),
        AdminEventLevel.Information,
        []);

    /// <summary>Event 6423: this host's own DNS resolvers have not answered the self-probe several times in a row.</summary>
    public static readonly AdminEventDefinition DnsResolversNotAnswering = new(
        ValidationArea + 23,
        nameof(DnsResolversNotAnswering),
        AdminEventLevel.Warning,
        [AdminFieldNames.DomainName, AdminFieldNames.ConsecutiveFailures, AdminFieldNames.Reason]);

    /// <summary>Event 6424: this host's own DNS resolvers answer the self-probe again.</summary>
    public static readonly AdminEventDefinition DnsResolversAnswering = new(
        ValidationArea + 24,
        nameof(DnsResolversAnswering),
        AdminEventLevel.Information,
        [AdminFieldNames.DomainName]);

    /// <summary>
    /// Event 6440: connections to Connection Targets on TCP port 80 and 443 go unanswered or are
    /// refused for many Accounts and networks at once, and hardly any are made: this host's own
    /// egress, a firewall that drops or rejects, the routes or an unreachable network, is the likely
    /// cause.
    /// </summary>
    public static readonly AdminEventDefinition ValidationConnectionsFailing = new(
        ValidationArea + 40,
        nameof(ValidationConnectionsFailing),
        AdminEventLevel.Warning,
        [
            AdminFieldNames.ConnectionAttempts,
            AdminFieldNames.ConnectedAttempts,
            AdminFieldNames.FailedAttempts,
            AdminFieldNames.Accounts,
            AdminFieldNames.Networks,
            AdminFieldNames.FailureClasses,
        ]);

    /// <summary>Event 6441: 6440 has cleared, for the resolution it names: connections to Connection Targets are made again, or none was tried for a full window.</summary>
    public static readonly AdminEventDefinition ValidationConnectionsRestored = new(
        ValidationArea + 41,
        nameof(ValidationConnectionsRestored),
        AdminEventLevel.Information,
        [AdminFieldNames.ConnectionAttempts, AdminFieldNames.ConnectedAttempts, AdminFieldNames.Resolution]);

    /// <summary>
    /// Event 6442: queries to the authoritative name servers of many zones, over TCP port 53, go
    /// unanswered for many Accounts at once, and hardly any are answered.
    /// </summary>
    public static readonly AdminEventDefinition ValidationDnsQueriesFailing = new(
        ValidationArea + 42,
        nameof(ValidationDnsQueriesFailing),
        AdminEventLevel.Warning,
        [
            AdminFieldNames.QueryAttempts,
            AdminFieldNames.AnsweredAttempts,
            AdminFieldNames.UnansweredAttempts,
            AdminFieldNames.Accounts,
            AdminFieldNames.Zones,
            AdminFieldNames.FailureClasses,
        ]);

    /// <summary>Event 6443: 6442 has cleared, for the resolution it names: authoritative name servers answer again, or none was asked for a full window.</summary>
    public static readonly AdminEventDefinition ValidationDnsQueriesRestored = new(
        ValidationArea + 43,
        nameof(ValidationDnsQueriesRestored),
        AdminEventLevel.Information,
        [AdminFieldNames.QueryAttempts, AdminFieldNames.AnsweredAttempts, AdminFieldNames.Resolution]);

    /// <summary>
    /// Event 6444: IPv6 connections fail where IPv4 ones to the same hosts are made, and no IPv6
    /// connection is: every dual-stack Validation waits for its IPv6 connection to fail first.
    /// </summary>
    public static readonly AdminEventDefinition ValidationIpv6ConnectionsFailing = new(
        ValidationArea + 44,
        nameof(ValidationIpv6ConnectionsFailing),
        AdminEventLevel.Warning,
        [AdminFieldNames.FallbackAttempts, AdminFieldNames.Targets, AdminFieldNames.Accounts, AdminFieldNames.FailureClasses]);

    /// <summary>Event 6445: 6444 has cleared, for the resolution it names: an IPv6 connection was made, or none was tried for a full window.</summary>
    public static readonly AdminEventDefinition ValidationIpv6ConnectionsRestored = new(
        ValidationArea + 45,
        nameof(ValidationIpv6ConnectionsRestored),
        AdminEventLevel.Information,
        [AdminFieldNames.Ipv6Connections, AdminFieldNames.Resolution]);

    // The ACME Server's own sinks and certificates.

    /// <summary>
    /// Event 6500: the flood control held Admin Events back over its hourly cap
    /// (<see cref="AdminEventFloodControl.CapPerWindow"/>), and this one event counts them.
    /// </summary>
    public static readonly AdminEventDefinition AdminEventsSuppressed = new(
        // Stryker disable once Arithmetic: minus zero is plus zero
        SinksAndCertificatesArea + 0,
        nameof(AdminEventsSuppressed),
        AdminEventLevel.Warning,
        [AdminFieldNames.SuppressedEvents, AdminFieldNames.Until, AdminFieldNames.SuppressedEventIds]);

    /// <summary>Event 6501: Audit Events cannot be written to the audit channel, and are lost (Audit Event 5004).</summary>
    public static readonly AdminEventDefinition AuditEventsNotWritten = new(
        SinksAndCertificatesArea + 1,
        nameof(AuditEventsNotWritten),
        AdminEventLevel.Error,
        [AdminFieldNames.Reason]);

    /// <summary>Event 6502: Audit Events are written again after 6501.</summary>
    public static readonly AdminEventDefinition AuditEventsWrittenAgain = new(
        SinksAndCertificatesArea + 2,
        nameof(AuditEventsWrittenAgain),
        AdminEventLevel.Information,
        [AdminFieldNames.FailedWrites]);

    /// <summary>Event 6503: the Diagnostic Log cannot be written, or its directory cannot be listed.</summary>
    public static readonly AdminEventDefinition DiagnosticLogNotWritten = new(
        SinksAndCertificatesArea + 3,
        nameof(DiagnosticLogNotWritten),
        AdminEventLevel.Error,
        [AdminFieldNames.Reason]);

    /// <summary>Event 6504: the Diagnostic Log is written again after 6503.</summary>
    public static readonly AdminEventDefinition DiagnosticLogWrittenAgain = new(
        SinksAndCertificatesArea + 4,
        nameof(DiagnosticLogWrittenAgain),
        AdminEventLevel.Information,
        []);

    /// <summary>Event 6505: a background or discovery work unit failed on several consecutive attempts.</summary>
    public static readonly AdminEventDefinition WorkUnitFailing = new(
        SinksAndCertificatesArea + 5,
        nameof(WorkUnitFailing),
        AdminEventLevel.Warning,
        [AdminFieldNames.WorkUnit, AdminFieldNames.Cycle, AdminFieldNames.ConsecutiveFailures, AdminFieldNames.Reason]);

    /// <summary>Event 6506: the work unit of 6505 ran and succeeded.</summary>
    public static readonly AdminEventDefinition WorkUnitRecovered = new(
        SinksAndCertificatesArea + 6,
        nameof(WorkUnitRecovered),
        AdminEventLevel.Information,
        [AdminFieldNames.WorkUnit, AdminFieldNames.Cycle]);

    /// <summary>
    /// How many <see cref="CertificateRequiresManualAction"/> events one Certification Authority
    /// writes in a <see cref="ManualCertificateActionWindow"/>; beyond it, one
    /// <see cref="CertificatesRequiringManualActionSuppressed"/> counts the rest. A constant recorded
    /// in ADR 0009, not a setting.
    /// </summary>
    public const int ManualCertificateActionsPerWindow = 10;

    /// <summary>The span <see cref="ManualCertificateActionsPerWindow"/> counts over.</summary>
    public static readonly TimeSpan ManualCertificateActionWindow = TimeSpan.FromHours(1);

    /// <summary>
    /// Event 6520: a Request Agent Certificate in use expires within
    /// <c>Acme:Health:RequestAgentCertificateExpiryWarning</c>.
    /// </summary>
    public static readonly AdminEventDefinition RequestAgentCertificateExpiring = new(
        SinksAndCertificatesArea + 20,
        nameof(RequestAgentCertificateExpiring),
        AdminEventLevel.Warning,
        [AdminFieldNames.RequestAgentCertificateThumbprint, AdminFieldNames.NotAfter, AdminFieldNames.PublishedTemplates]);

    /// <summary>Event 6521: a Request Agent Certificate that was in use has expired and nothing replaced it.</summary>
    public static readonly AdminEventDefinition RequestAgentCertificateExpired = new(
        SinksAndCertificatesArea + 21,
        nameof(RequestAgentCertificateExpired),
        AdminEventLevel.Error,
        [AdminFieldNames.RequestAgentCertificateThumbprint, AdminFieldNames.NotAfter, AdminFieldNames.PublishedTemplates]);

    /// <summary>Event 6522: the Request Agent Certificate that was near or past its expiry is no longer a concern: replaced, no longer needed, or outside a shortened warning window.</summary>
    public static readonly AdminEventDefinition RequestAgentCertificateExpiryCleared = new(
        SinksAndCertificatesArea + 22,
        nameof(RequestAgentCertificateExpiryCleared),
        AdminEventLevel.Information,
        [AdminFieldNames.RequestAgentCertificateThumbprint]);

    /// <summary>Event 6523: a newer Request Agent Certificate is passed over because its private key cannot be read.</summary>
    public static readonly AdminEventDefinition RequestAgentCertificateKeyUnreadable = new(
        SinksAndCertificatesArea + 23,
        nameof(RequestAgentCertificateKeyUnreadable),
        AdminEventLevel.Error,
        [AdminFieldNames.RequestAgentCertificateThumbprint, AdminFieldNames.InUseCertificateThumbprint]);

    /// <summary>Event 6524: the newer Request Agent Certificate is no longer passed over.</summary>
    public static readonly AdminEventDefinition RequestAgentCertificateKeyReadable = new(
        SinksAndCertificatesArea + 24,
        nameof(RequestAgentCertificateKeyReadable),
        AdminEventLevel.Information,
        [AdminFieldNames.RequestAgentCertificateThumbprint]);

    /// <summary>
    /// Event 6525: the local machine's certificate store could not be read while a Certificate
    /// Template requires an authorized signature.
    /// </summary>
    public static readonly AdminEventDefinition RequestAgentCertificateStoreUnreadable = new(
        SinksAndCertificatesArea + 25,
        nameof(RequestAgentCertificateStoreUnreadable),
        AdminEventLevel.Error,
        [AdminFieldNames.Reason]);

    /// <summary>Event 6526: the local machine's certificate store can be read again.</summary>
    public static readonly AdminEventDefinition RequestAgentCertificateStoreReadable = new(
        SinksAndCertificatesArea + 26,
        nameof(RequestAgentCertificateStoreReadable),
        AdminEventLevel.Information,
        []);

    /// <summary>Event 6527: a finalize could not sign its request with the Request Agent Certificate.</summary>
    public static readonly AdminEventDefinition RequestAgentSigningFailing = new(
        SinksAndCertificatesArea + 27,
        nameof(RequestAgentSigningFailing),
        AdminEventLevel.Error,
        [AdminFieldNames.RequestAgentCertificateThumbprint, AdminFieldNames.Reason]);

    /// <summary>Event 6528: the Request Agent Certificate that failed to sign has signed a request again.</summary>
    public static readonly AdminEventDefinition RequestAgentSigningSucceeded = new(
        SinksAndCertificatesArea + 28,
        nameof(RequestAgentSigningSucceeded),
        AdminEventLevel.Information,
        [AdminFieldNames.RequestAgentCertificateThumbprint]);

    /// <summary>
    /// Event 6529: the audit channel is full and overwrites Audit Events younger than
    /// <c>Acme:Health:AuditChannelMinimumRetention</c>: Wrap Pressure.
    /// </summary>
    public static readonly AdminEventDefinition AuditChannelWrapPressure = new(
        SinksAndCertificatesArea + 29,
        nameof(AuditChannelWrapPressure),
        AdminEventLevel.Warning,
        [AdminFieldNames.UsedBytes, AdminFieldNames.MaximumBytes, AdminFieldNames.RetentionSeconds, AdminFieldNames.MinimumRetentionSeconds]);

    /// <summary>Event 6530: the audit channel reaches back as far as it is expected to again.</summary>
    public static readonly AdminEventDefinition AuditChannelWrapPressureCleared = new(
        SinksAndCertificatesArea + 30,
        nameof(AuditChannelWrapPressureCleared),
        AdminEventLevel.Information,
        []);

    /// <summary>Event 6531: the certificate the HTTPS binding presents for <c>Acme:BaseUrl</c> expires within 30 days.</summary>
    public static readonly AdminEventDefinition HttpsCertificateExpiring = new(
        SinksAndCertificatesArea + 31,
        nameof(HttpsCertificateExpiring),
        AdminEventLevel.Warning,
        [AdminFieldNames.HostName, AdminFieldNames.HttpsCertificateThumbprint, AdminFieldNames.NotAfter]);

    /// <summary>Event 6532: the certificate the HTTPS binding presents no longer expires within 30 days, so event 6531 or 6533 is over.</summary>
    public static readonly AdminEventDefinition HttpsCertificateRenewed = new(
        SinksAndCertificatesArea + 32,
        nameof(HttpsCertificateRenewed),
        AdminEventLevel.Information,
        [AdminFieldNames.HostName, AdminFieldNames.HttpsCertificateThumbprint, AdminFieldNames.NotAfter]);

    /// <summary>Event 6533: the certificate of event 6531 has expired, and the HTTPS binding still presents it.</summary>
    public static readonly AdminEventDefinition HttpsCertificateExpired = new(
        SinksAndCertificatesArea + 33,
        nameof(HttpsCertificateExpired),
        AdminEventLevel.Error,
        HttpsCertificateExpiring.OwnFieldNames);

    /// <summary>
    /// Event 6590: a request or a Validation attempt failed with an exception nothing handled: a
    /// defect. Once a day per exception type, counting the occurrences in between.
    /// </summary>
    public static readonly AdminEventDefinition UnhandledExceptionsThrown = new(
        SinksAndCertificatesArea + 90,
        nameof(UnhandledExceptionsThrown),
        AdminEventLevel.Warning,
        [AdminFieldNames.ExceptionType, AdminFieldNames.Operation, AdminFieldNames.Occurrences]);

    /// <summary>
    /// Event 6591: a day has passed without another exception of the type of 6590; it has cleared.
    /// </summary>
    public static readonly AdminEventDefinition UnhandledExceptionsSubsided = new(
        SinksAndCertificatesArea + 91,
        nameof(UnhandledExceptionsSubsided),
        AdminEventLevel.Information,
        [AdminFieldNames.ExceptionType, AdminFieldNames.Occurrences]);

    // Certificates and clients.

    /// <summary>
    /// Event 6600: an Account has failed its Authorization for the same Identifier as many times in a
    /// row as the <see cref="ClientFailureMonitor"/>'s threshold, once by default, the last time on a
    /// Challenge the Validation Target answered or could not be reached for.
    /// </summary>
    public static readonly AdminEventDefinition ValidationFailing = new(
        // Stryker disable once Arithmetic: minus zero is plus zero
        CertificatesAndClientsArea + 0,
        nameof(ValidationFailing),
        AdminEventLevel.Warning,
        [
            AdminFieldNames.AccountId, AdminFieldNames.AccountThumbprint, AdminFieldNames.SourceAddress, AdminFieldNames.Identifier,
            AdminFieldNames.ChallengeType, AdminFieldNames.ConsecutiveFailures, AdminFieldNames.ErrorType, AdminFieldNames.ErrorDetail,
        ]);

    /// <summary>
    /// Event 6601: as <see cref="ValidationFailing"/>, the last time because the address policy
    /// refused every address the Validation Target had.
    /// </summary>
    public static readonly AdminEventDefinition ValidationTargetRefused = new(
        CertificatesAndClientsArea + 1,
        nameof(ValidationTargetRefused),
        AdminEventLevel.Warning,
        ValidationFailing.OwnFieldNames);

    /// <summary>
    /// Event 6602: a Certification Authority has denied the requests of an Account for the same
    /// Certificate Template as many times in a row as the <see cref="ClientFailureMonitor"/>'s
    /// threshold, once by default.
    /// </summary>
    public static readonly AdminEventDefinition CertificationAuthorityDenying = new(
        CertificatesAndClientsArea + 2,
        nameof(CertificationAuthorityDenying),
        AdminEventLevel.Warning,
        [
            AdminFieldNames.AccountId, AdminFieldNames.AccountThumbprint, AdminFieldNames.SourceAddress, AdminFieldNames.CertificationAuthority,
            AdminFieldNames.CertificateTemplate, AdminFieldNames.ConsecutiveFailures, AdminFieldNames.Reason,
        ]);

    /// <summary>
    /// Event 6603: the condition of event 6600, 6601 or 6602 ended, for the
    /// <see cref="ClientFailureMonitor.Resolutions">resolution</see> it names: the pair succeeded, it
    /// has not failed for <see cref="ClientFailureMonitor.ForgetAfter"/>, or its Account was deactivated.
    /// </summary>
    public static readonly AdminEventDefinition ClientFailureCleared = new(
        CertificatesAndClientsArea + 3,
        nameof(ClientFailureCleared),
        AdminEventLevel.Information,
        [AdminFieldNames.AccountId, AdminFieldNames.Identifier, AdminFieldNames.CertificateTemplate, AdminFieldNames.Resolution]);

    /// <summary>
    /// Event 6604: an Account has more conditions of failures in a row than
    /// <see cref="ClientFailureMonitor.MaximumOpenConditionsPerAccount"/>, the most written for one
    /// Account singly, and this one event counts them all.
    /// </summary>
    public static readonly AdminEventDefinition AccountFailuresPersist = new(
        CertificatesAndClientsArea + 4,
        nameof(AccountFailuresPersist),
        AdminEventLevel.Warning,
        [AdminFieldNames.AccountId, AdminFieldNames.AccountThumbprint, AdminFieldNames.SourceAddress, AdminFieldNames.Count]);

    /// <summary>
    /// Event 6605: the Account of event 6604 is back to as many failures as are written singly, or
    /// fewer, for the <see cref="ClientFailureMonitor.Resolutions">resolution</see> it names.
    /// </summary>
    public static readonly AdminEventDefinition AccountFailuresCleared = new(
        CertificatesAndClientsArea + 5,
        nameof(AccountFailuresCleared),
        AdminEventLevel.Information,
        [AdminFieldNames.AccountId, AdminFieldNames.Count, AdminFieldNames.Resolution]);

    /// <summary>Event 6606: a certificate this ACME Server issued is past its renewal, and no later certificate covers all its Identifiers.</summary>
    public static readonly AdminEventDefinition CertificateRenewalOverdue = new(
        CertificatesAndClientsArea + 6,
        nameof(CertificateRenewalOverdue),
        AdminEventLevel.Warning,
        [
            AdminFieldNames.AccountId, AdminFieldNames.CertificationAuthority, AdminFieldNames.CertificateSerialNumber, AdminFieldNames.NotAfter,
            AdminFieldNames.UnrenewedIdentifiers, AdminFieldNames.SuccessorSerialNumbers,
        ]);

    /// <summary>Event 6607: the certificate of event 6606 expires within <see cref="Renewal.RenewalContinuity.ExpiringWithin"/>, still not renewed.</summary>
    public static readonly AdminEventDefinition CertificateExpiringUnrenewed = new(
        CertificatesAndClientsArea + 7,
        nameof(CertificateExpiringUnrenewed),
        AdminEventLevel.Error,
        CertificateRenewalOverdue.OwnFieldNames);

    /// <summary>Event 6608: a certificate this ACME Server issued expired, and no later certificate covers all its Identifiers.</summary>
    public static readonly AdminEventDefinition CertificateExpiredUnrenewed = new(
        CertificatesAndClientsArea + 8,
        nameof(CertificateExpiredUnrenewed),
        AdminEventLevel.Error,
        CertificateRenewalOverdue.OwnFieldNames);

    /// <summary>Event 6609: the certificate of event 6606 or 6607 was renewed or revoked.</summary>
    public static readonly AdminEventDefinition CertificateRenewalResolved = new(
        CertificatesAndClientsArea + 9,
        nameof(CertificateRenewalResolved),
        AdminEventLevel.Information,
        [
            AdminFieldNames.AccountId, AdminFieldNames.CertificationAuthority, AdminFieldNames.CertificateSerialNumber, AdminFieldNames.NotAfter,
            AdminFieldNames.Resolution, AdminFieldNames.SuccessorSerialNumbers, AdminFieldNames.Reason,
        ]);

    /// <summary>
    /// Event 6610: more certificates became overdue in one evaluation than its
    /// <see cref="Renewal.RenewalContinuity.MaximumSingleEvents"/> single events had room for; one
    /// event counts them in place of event 6606.
    /// </summary>
    public static readonly AdminEventDefinition CertificatesRenewalOverdue = new(
        CertificatesAndClientsArea + 10,
        nameof(CertificatesRenewalOverdue),
        AdminEventLevel.Warning,
        [AdminFieldNames.Count, AdminFieldNames.Certificates]);

    /// <summary>Event 6611: as event 6610, in place of event 6607.</summary>
    public static readonly AdminEventDefinition CertificatesExpiringUnrenewed = new(
        CertificatesAndClientsArea + 11,
        nameof(CertificatesExpiringUnrenewed),
        AdminEventLevel.Error,
        CertificatesRenewalOverdue.OwnFieldNames);

    /// <summary>Event 6612: as event 6610, in place of event 6608.</summary>
    public static readonly AdminEventDefinition CertificatesExpiredUnrenewed = new(
        CertificatesAndClientsArea + 12,
        nameof(CertificatesExpiredUnrenewed),
        AdminEventLevel.Error,
        CertificatesRenewalOverdue.OwnFieldNames);

    /// <summary>Event 6613: as event 6610, in place of event 6609.</summary>
    public static readonly AdminEventDefinition CertificatesRenewalResolved = new(
        CertificatesAndClientsArea + 13,
        nameof(CertificatesRenewalResolved),
        AdminEventLevel.Information,
        CertificatesRenewalOverdue.OwnFieldNames);

    /// <summary>Every Admin Event the ACME Server writes, in identifier order.</summary>
    public static IReadOnlyList<AdminEventDefinition> All { get; } =
    [
        CertificationAuthorityCannotBeReached,
        CertificationAuthorityCanBeReached,
        CertificateTemplateUnreachable,
        CertificateTemplateReachable,
        RevocationPathBlocked,
        RevocationPermissionMissing,
        RevocationUsable,
        CertificationAuthorityRefusesRequests,
        CertificationAuthorityAcceptsRequests,
        CertificatesShortenedByCertificationAuthorityExpiry,
        CertificatesNoLongerShortened,
        IssuingCertificationAuthorityIsRoot,
        IssuingCertificationAuthorityNoLongerRoot,
        CertificationAuthorityNameShared,
        CertificationAuthorityNameNoLongerShared,
        CertificateRequiresManualAction,
        CertificatesRequiringManualActionSuppressed,
        CertificationAuthorityCallHung,
        CertificationAuthorityCallsAnswered,
        CertificationAuthorityDenyingRequests,
        CertificationAuthorityDenialsSubsided,
        CertificationAuthorityHeldRequestPending,
        CertificationAuthorityFailedRequest,
        CertificationAuthorityCertificateUnreadable,
        CertificationAuthorityHeldCertificateDiffers,
        RequestAgentSignatureRefused,
        CertificationAuthorityAnswerCleared,
        ActiveDirectoryUnreadable,
        ActiveDirectoryUnreadableTooLong,
        ActiveDirectoryReadable,
        EnrollmentIdentityUnresolved,
        EnrollmentIdentityResolved,
        NoCertificateTemplateServable,
        NoDefaultCertificateTemplate,
        DefaultCertificateTemplateAmbiguous,
        DefaultCertificateTemplateSelected,
        PublishedTemplateNoLongerServable,
        PublishedTemplateServableAgain,
        TemplateSelectionAmbiguous,
        TemplateSelectionResolved,
        TemplateNoLongerAcceptsIssuedKeys,
        TemplateAcceptsIssuedKeys,
        DiscoveryCycleStalled,
        DiscoveryCycleResumed,
        DatabaseCannotBeReached,
        DatabaseCanBeReached,
        DatabaseNearSizeLimit,
        DatabaseAtSizeLimit,
        DatabaseBelowSizeThreshold,
        DatabaseBusy,
        DatabaseNoLongerBusy,
        SettingsReloadRejected,
        SettingsReloadRejectionEnded,
        ServiceStartRefused,
        LegacyTlsNegotiated,
        QueryTargetsExcludeDomainNameServers,
        QueryTargetsIncludeDomainNameServers,
        AdministrationLibraryNotLoaded,
        AdministrationLibraryNotLoadedCleared,
        ValidationChallengesOverdue,
        ValidationQueueUnreadable,
        ValidationResumed,
        DnsResolversNotAnswering,
        DnsResolversAnswering,
        ValidationConnectionsFailing,
        ValidationConnectionsRestored,
        ValidationDnsQueriesFailing,
        ValidationDnsQueriesRestored,
        ValidationIpv6ConnectionsFailing,
        ValidationIpv6ConnectionsRestored,
        AdminEventsSuppressed,
        AuditEventsNotWritten,
        AuditEventsWrittenAgain,
        DiagnosticLogNotWritten,
        DiagnosticLogWrittenAgain,
        WorkUnitFailing,
        WorkUnitRecovered,
        RequestAgentCertificateExpiring,
        RequestAgentCertificateExpired,
        RequestAgentCertificateExpiryCleared,
        RequestAgentCertificateKeyUnreadable,
        RequestAgentCertificateKeyReadable,
        RequestAgentCertificateStoreUnreadable,
        RequestAgentCertificateStoreReadable,
        RequestAgentSigningFailing,
        RequestAgentSigningSucceeded,
        AuditChannelWrapPressure,
        AuditChannelWrapPressureCleared,
        HttpsCertificateExpiring,
        HttpsCertificateRenewed,
        HttpsCertificateExpired,
        UnhandledExceptionsThrown,
        UnhandledExceptionsSubsided,
        ValidationFailing,
        ValidationTargetRefused,
        CertificationAuthorityDenying,
        ClientFailureCleared,
        AccountFailuresPersist,
        AccountFailuresCleared,
        CertificateRenewalOverdue,
        CertificateExpiringUnrenewed,
        CertificateExpiredUnrenewed,
        CertificateRenewalResolved,
        CertificatesRenewalOverdue,
        CertificatesExpiringUnrenewed,
        CertificatesExpiredUnrenewed,
        CertificatesRenewalResolved,
    ];

    /// <summary>
    /// Every event that begins a condition, by identifier, with the identifier of the event that
    /// clears it: what an administrator, or a collector, pairs a beginning with. Several beginnings
    /// of one condition, a Warning and the Error it grows into say, share their clear.
    /// </summary>
    /// <remarks>
    /// Together with <see cref="OneOffs"/> it covers <see cref="All"/> exactly, and a test holds it
    /// to that and to the chapter, so that a new condition cannot be declared without its clear.
    /// </remarks>
    public static IReadOnlyDictionary<int, int> ClearingOf { get; } = new Dictionary<int, int>
    {
        [CertificationAuthorityCannotBeReached.Id] = CertificationAuthorityCanBeReached.Id,
        [CertificateTemplateUnreachable.Id] = CertificateTemplateReachable.Id,
        [RevocationPathBlocked.Id] = RevocationUsable.Id,
        [RevocationPermissionMissing.Id] = RevocationUsable.Id,
        [CertificationAuthorityRefusesRequests.Id] = CertificationAuthorityAcceptsRequests.Id,
        [CertificatesShortenedByCertificationAuthorityExpiry.Id] = CertificatesNoLongerShortened.Id,
        [IssuingCertificationAuthorityIsRoot.Id] = IssuingCertificationAuthorityNoLongerRoot.Id,
        [CertificationAuthorityNameShared.Id] = CertificationAuthorityNameNoLongerShared.Id,
        [CertificationAuthorityCallHung.Id] = CertificationAuthorityCallsAnswered.Id,
        [CertificationAuthorityDenyingRequests.Id] = CertificationAuthorityDenialsSubsided.Id,
        [CertificationAuthorityHeldRequestPending.Id] = CertificationAuthorityAnswerCleared.Id,
        [CertificationAuthorityFailedRequest.Id] = CertificationAuthorityAnswerCleared.Id,
        [CertificationAuthorityCertificateUnreadable.Id] = CertificationAuthorityAnswerCleared.Id,
        [CertificationAuthorityHeldCertificateDiffers.Id] = CertificationAuthorityAnswerCleared.Id,
        [RequestAgentSignatureRefused.Id] = CertificationAuthorityAnswerCleared.Id,
        [ActiveDirectoryUnreadable.Id] = ActiveDirectoryReadable.Id,
        [ActiveDirectoryUnreadableTooLong.Id] = ActiveDirectoryReadable.Id,
        [EnrollmentIdentityUnresolved.Id] = EnrollmentIdentityResolved.Id,
        [NoCertificateTemplateServable.Id] = DefaultCertificateTemplateSelected.Id,
        [NoDefaultCertificateTemplate.Id] = DefaultCertificateTemplateSelected.Id,
        [DefaultCertificateTemplateAmbiguous.Id] = DefaultCertificateTemplateSelected.Id,
        [PublishedTemplateNoLongerServable.Id] = PublishedTemplateServableAgain.Id,
        [TemplateSelectionAmbiguous.Id] = TemplateSelectionResolved.Id,
        [TemplateNoLongerAcceptsIssuedKeys.Id] = TemplateAcceptsIssuedKeys.Id,
        [DiscoveryCycleStalled.Id] = DiscoveryCycleResumed.Id,
        [DatabaseCannotBeReached.Id] = DatabaseCanBeReached.Id,
        [DatabaseNearSizeLimit.Id] = DatabaseBelowSizeThreshold.Id,
        [DatabaseAtSizeLimit.Id] = DatabaseBelowSizeThreshold.Id,
        [DatabaseBusy.Id] = DatabaseNoLongerBusy.Id,
        [SettingsReloadRejected.Id] = SettingsReloadRejectionEnded.Id,
        [QueryTargetsExcludeDomainNameServers.Id] = QueryTargetsIncludeDomainNameServers.Id,
        [AdministrationLibraryNotLoaded.Id] = AdministrationLibraryNotLoadedCleared.Id,
        [ValidationChallengesOverdue.Id] = ValidationResumed.Id,
        [ValidationQueueUnreadable.Id] = ValidationResumed.Id,
        [DnsResolversNotAnswering.Id] = DnsResolversAnswering.Id,
        [ValidationConnectionsFailing.Id] = ValidationConnectionsRestored.Id,
        [ValidationDnsQueriesFailing.Id] = ValidationDnsQueriesRestored.Id,
        [ValidationIpv6ConnectionsFailing.Id] = ValidationIpv6ConnectionsRestored.Id,
        [AuditEventsNotWritten.Id] = AuditEventsWrittenAgain.Id,
        [DiagnosticLogNotWritten.Id] = DiagnosticLogWrittenAgain.Id,
        [WorkUnitFailing.Id] = WorkUnitRecovered.Id,
        [RequestAgentCertificateExpiring.Id] = RequestAgentCertificateExpiryCleared.Id,
        [RequestAgentCertificateExpired.Id] = RequestAgentCertificateExpiryCleared.Id,
        [RequestAgentCertificateKeyUnreadable.Id] = RequestAgentCertificateKeyReadable.Id,
        [RequestAgentCertificateStoreUnreadable.Id] = RequestAgentCertificateStoreReadable.Id,
        [RequestAgentSigningFailing.Id] = RequestAgentSigningSucceeded.Id,
        [AuditChannelWrapPressure.Id] = AuditChannelWrapPressureCleared.Id,
        [HttpsCertificateExpiring.Id] = HttpsCertificateRenewed.Id,
        [HttpsCertificateExpired.Id] = HttpsCertificateRenewed.Id,
        [UnhandledExceptionsThrown.Id] = UnhandledExceptionsSubsided.Id,
        [ValidationFailing.Id] = ClientFailureCleared.Id,
        [ValidationTargetRefused.Id] = ClientFailureCleared.Id,
        [CertificationAuthorityDenying.Id] = ClientFailureCleared.Id,
        [AccountFailuresPersist.Id] = AccountFailuresCleared.Id,
    };

    /// <summary>
    /// The events that begin no condition with a clear: one per occurrence, such as one per
    /// certificate or one per refused start. Each says so in the chapter.
    /// </summary>
    public static IReadOnlySet<int> OneOffs { get; } = new HashSet<int>
    {
        CertificateRequiresManualAction.Id,
        CertificatesRequiringManualActionSuppressed.Id,
        ServiceStartRefused.Id,
        LegacyTlsNegotiated.Id,
        AdminEventsSuppressed.Id,
        CertificateRenewalOverdue.Id,
        CertificateExpiringUnrenewed.Id,
        CertificateExpiredUnrenewed.Id,
        CertificateRenewalResolved.Id,
        CertificatesRenewalOverdue.Id,
        CertificatesExpiringUnrenewed.Id,
        CertificatesExpiredUnrenewed.Id,
        CertificatesRenewalResolved.Id,
    };

    /// <summary>Identifiers no longer written. Never reused.</summary>
    public static IReadOnlySet<int> Retired { get; } = new HashSet<int>();

    /// <summary>The first identifier of the area an identifier belongs to.</summary>
    public static int AreaOf(int id) => id / AreaBlockSize * AreaBlockSize;

    /// <summary>
    /// Builds <see cref="AdminEventsSuppressed"/> for a window of the cap: how many events were held
    /// back, and which, each identifier with its count.
    /// </summary>
    /// <param name="windowStart">When the window began; the event's <c>Since</c>.</param>
    /// <param name="windowEnd">When the window ended.</param>
    /// <param name="suppressed">The identifiers held back and how often each was, in any order.</param>
    public static AdminEvent AdminEventsSuppressedEvent(
        DateTimeOffset windowStart,
        DateTimeOffset windowEnd,
        IReadOnlyDictionary<int, int> suppressed) =>
        AdminEventsSuppressed.Create(
            AdminEventEnvelope.ForOccurrence(nameof(AdminEventsSuppressed), windowStart, CorrelationContext.None),
            AdminFieldValues.Number(suppressed.Values.Sum()),
            EventFieldValues.Timestamp(windowEnd.UtcDateTime),
            string.Join(' ', suppressed.OrderBy(entry => entry.Key).Select(entry => $"{AdminFieldValues.Number(entry.Key)}={AdminFieldValues.Number(entry.Value)}")));

    /// <summary>
    /// The shape every answer of a Certification Authority that a Servable template should never
    /// produce shares: where, the latest request, what was said, and how often since it began.
    /// </summary>
    private static AdminEventDefinition UnexpectedAnswer(int offset, string name, AdminEventLevel level) => new(
        CertificationAuthorityArea + offset,
        name,
        level,
        [
            AdminFieldNames.CertificationAuthority,
            AdminFieldNames.CertificateTemplate,
            AdminFieldNames.RequestId,
            AdminFieldNames.HResult,
            AdminFieldNames.Detail,
            AdminFieldNames.Occurrences,
        ]);
}
