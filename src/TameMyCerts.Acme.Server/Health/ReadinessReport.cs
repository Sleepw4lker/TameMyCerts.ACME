using System.Globalization;
using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Persistence.Capacity;
using TameMyCerts.Acme.Server.Administration;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.Capacity;
using TameMyCerts.Acme.Server.Composition;
using TameMyCerts.Acme.Server.Hosting;
using TameMyCerts.Acme.Server.Protocol;
using TameMyCerts.Acme.Server.Revocation;
using TameMyCerts.Acme.Validation;

namespace TameMyCerts.Acme.Server.Health;

/// <summary>
/// Assembles the readiness report out of what the ACME Server already knows about itself.
/// </summary>
/// <remarks>
/// <para>
/// Almost nothing is measured here. The database's size and the Certification Authorities'
/// reachability are taken in the background cycle and held in their monitors, so that a monitor
/// polling this endpoint cannot make the ACME Server connect to every Certification Authority on
/// demand, and so that what is reported is the outcome of a real operation rather than of a probe
/// performed for the report's benefit. The one thing read at request time is the audit channel's
/// oldest event, which is a local query answered from the first record the channel holds.
/// </para>
/// <para>
/// The overall state is the worst of the parts, and only a part that stops the ACME Server
/// serving at all makes it unhealthy: an unreachable database, a directory that has never been
/// read, or a view in which no Certificate Template is Servable, so that the directory offers no
/// Profile and is refused (ADR 0028, ADR 0055). Everything else degrades.
/// </para>
/// </remarks>
public sealed class ReadinessReport(
    DatabaseCapacityMonitor database,
    DatabaseSchemaCheck schema,
    ProfileCatalog profiles,
    IssuedKeysMonitor issuedKeys,
    CertificationAuthorityReachabilityMonitor reachability,
    LoggingHealth logging,
    IAuditChannelRegistration auditChannel,
    AdminEventFloodControl adminEvents,
    ConfigurationReloadJudge configuration,
    WorkUnitHealth workUnits,
    ValidationEngineMonitor validation,
    TrustedProxyMonitor trustedProxies,
    IOptionsMonitor<HealthOptions> options,
    IOptionsMonitor<RevocationOptions> revocation,
    AdministrationLibraryCheck administrationLibrary,
    TimeProvider clock)
{
    /// <summary>
    /// Assembles the report as things stand now; the overall state is the worst of the parts.
    /// Everything discovery knows is read from one Discovery View, so that one report never mixes
    /// two refreshes.
    /// </summary>
    public ReadinessDocument Compose()
    {
        DateTimeOffset now = clock.GetUtcNow();
        HealthOptions thresholds = options.CurrentValue;
        DiscoveryView view = profiles.Current;

        DatabaseHealthDocument databaseHealth = DescribeDatabase();
        DiscoveryHealthDocument discoveryHealth = DescribeDiscovery(view, thresholds);
        IReadOnlyList<CertificationAuthorityHealthDocument> certificationAuthorities = DescribeCertificationAuthorities(view, now, thresholds);
        RevocationHealthDocument revocationHealth = DescribeRevocation();
        ValidationHealthDocument validationEngine = DescribeValidation();
        SinkHealthDocument auditSink = DescribeAuditSink();
        SinkHealthDocument diagnosticLog = DescribeDiagnosticLog();
        AuditChannelHealthDocument channel = DescribeAuditChannel(now, thresholds);
        AdminChannelHealthDocument adminChannel = DescribeAdminChannel();
        ConfigurationHealthDocument settings = DescribeConfiguration();
        BackgroundWorkHealthDocument backgroundWork = DescribeBackgroundWork();
        List<RequestAgentCertificateHealthDocument>? requestAgentCertificates =
            DescribeRequestAgentCertificates(view, now, thresholds);

        HealthState overall = Worst(
        [
            databaseHealth.Status,
            discoveryHealth.Status,
            .. certificationAuthorities.Select(certificationAuthority => certificationAuthority.Status),
            revocationHealth.Status,
            validationEngine.Status,
            auditSink.Status,
            diagnosticLog.Status,
            channel.Status,
            adminChannel.Status,
            settings.Status,
            backgroundWork.Status,
            .. requestAgentCertificates?.Select(certificate => certificate.Status) ?? [],
        ]);

        return new ReadinessDocument
        {
            Status = overall,
            CheckedAt = Timestamp(now),
            Database = databaseHealth,
            Discovery = discoveryHealth,
            CertificationAuthorities = certificationAuthorities,
            Revocation = revocationHealth,
            Validation = validationEngine,
            AuditSink = auditSink,
            DiagnosticLog = diagnosticLog,
            AuditChannel = channel,
            AdminChannel = adminChannel,
            Configuration = settings,
            BackgroundWork = backgroundWork,
            RequestAgentCertificates = requestAgentCertificates,
            RequestAgentCertificatesInStore = DescribeRequestAgentCertificatesInStore(view),
        };
    }

    /// <summary>
    /// Every certificate discovery last read from the store that carries the Certificate Request
    /// Agent extended key usage, expired and not yet valid included, or null when there is none.
    /// </summary>
    /// <remarks>
    /// Facts only, and outside the overall state: a host that merely holds such a certificate
    /// degrades nothing, and status stays with <c>requestAgentCertificates</c>. No template is
    /// named, so there is no second selection to keep in step with
    /// <see cref="RequestAgentCertificateSelection"/>. Listed in the order selection ranks them,
    /// newest first, so that two nodes reading the same store report the same list.
    /// </remarks>
    private static List<RequestAgentCertificateInStoreDocument>? DescribeRequestAgentCertificatesInStore(DiscoveryView view)
    {
        List<RequestAgentCertificateInStoreDocument> certificates =
        [
            .. RequestAgentCertificateSelection
                .Ranked(view.RequestAgentCandidates
                    .Where(candidate => candidate.ApplicationPolicies.Contains(RequestAgentCertificateSelection.CertificateRequestAgentPolicy)))
                .Select(candidate => new RequestAgentCertificateInStoreDocument
                {
                    Thumbprint = candidate.Thumbprint,
                    NotBefore = AcmeTimestamp.Format(candidate.NotBefore),
                    NotAfter = AcmeTimestamp.Format(candidate.NotAfter),
                    ApplicationPolicies = [.. candidate.ApplicationPolicies.Order(StringComparer.Ordinal)],
                    IssuancePolicies = [.. candidate.IssuancePolicies.Order(StringComparer.Ordinal)],
                    PrivateKeyOpens = candidate.PrivateKeyAccessible,
                }),
        ];

        return certificates.Count is 0 ? null : certificates;
    }

    /// <summary>
    /// The settings file's standing: degraded while a section's last edit was refused, because the
    /// ACME Server is then running on values the administrator believes replaced (ADR 0059). Never
    /// unhealthy: it is serving, on the last configuration that was valid. The Trusted Proxy
    /// warnings ride along, and change nothing about the status.
    /// </summary>
    private ConfigurationHealthDocument DescribeConfiguration()
    {
        IReadOnlyList<ConfigurationRejection> rejected = configuration.Rejected;
        IReadOnlyList<CertificationAuthorityWarningDocument> warnings = trustedProxies.Warnings;
        IReadOnlyList<CertificationAuthorityWarningDocument>? listed = warnings.Count is 0 ? null : warnings;

        if (rejected.Count is 0)
        {
            return new ConfigurationHealthDocument { Status = HealthState.Healthy, Warnings = listed };
        }

        return new ConfigurationHealthDocument
        {
            Status = HealthState.Degraded,
            Rejected =
            [
                .. rejected.Select(rejection => new ConfigurationRejectionDocument
                {
                    Section = rejection.Section,
                    RejectedAt = Timestamp(rejection.RejectedAt),
                    Failures = rejection.Failures,
                }),
            ],
            Detail =
                "The last edit of the settings file was rejected for the sections listed, and their previous " +
                "values are in force. Correct the file; the next reload that passes clears this.",
            Warnings = listed,
        };
    }

    /// <summary>
    /// The work units of both cycles: degraded while one has failed on its last three attempts, so
    /// that a sweep which keeps failing is seen before what it should have prevented is (ADR 0028).
    /// Never unhealthy: the node still serves.
    /// </summary>
    private BackgroundWorkHealthDocument DescribeBackgroundWork()
    {
        IReadOnlyList<FailingWorkUnit> failing = workUnits.Failing;

        if (failing.Count is 0)
        {
            return new BackgroundWorkHealthDocument { Status = HealthState.Healthy };
        }

        return new BackgroundWorkHealthDocument
        {
            Status = HealthState.Degraded,
            Failing =
            [
                .. failing.Select(unit => new FailingWorkUnitDocument
                {
                    WorkUnit = unit.WorkUnit,
                    Cycle = unit.Cycle,
                    ConsecutiveFailures = unit.ConsecutiveFailures,
                    FailingSince = Timestamp(unit.FailingSince),
                    LastFailedAt = Timestamp(unit.LastFailedAt),
                    LastFailure = unit.LastFailure,
                }),
            ],
            Detail =
                $"These work units have failed on {WorkUnitHealth.FailedAttemptsBeforeDegraded} consecutive attempts; each is " +
                "retried at its next cycle and the Diagnostic Log has each failure with its exception. A unit clears the " +
                "next time it runs and succeeds.",
        };
    }

    /// <summary>
    /// Every Servable Published Template whose Certificate Template demands an authorized signature,
    /// or null when none does — the report then looks exactly as it did before this existed.
    /// </summary>
    /// <remarks>
    /// A Published Template that is not Servable is left out, whatever the reason, because most of
    /// the templates a Certification Authority publishes were never meant for ACME clients, and one
    /// demanding a signature cannot be told apart from one that was. A template with no usable
    /// certificate is therefore like any other that is not Servable: <c>discovery</c> names its
    /// defect, and Audit Event 4001 reports it if it was served before. A Servable one always has a
    /// selected certificate, so what is reported here is that certificate's expiry and its
    /// unreadable successor.
    /// </remarks>
    private static List<RequestAgentCertificateHealthDocument>? DescribeRequestAgentCertificates(
        DiscoveryView view,
        DateTimeOffset now,
        HealthOptions thresholds)
    {
        List<RequestAgentCertificateHealthDocument> certificates =
        [
            .. view.PublishedTemplates
                .Where(published => published.Template.RequestAgentSignature.IsDemanded && published.IsServable)
                .Select(published => DescribeRequestAgentCertificate(published.CertificationAuthority.Name, published.Template, now, thresholds)),
        ];

        return certificates.Count is 0 ? null : certificates;
    }

    private static RequestAgentCertificateHealthDocument DescribeRequestAgentCertificate(
        string certificationAuthorityName,
        CertificateTemplate template,
        DateTimeOffset now,
        HealthOptions thresholds)
    {
        RequestAgentCertificateChoice choice = template.RequestAgentSignature.Certificate;

        // A Servable template that demands a signature always has a certificate selected
        // (Servability.SignatureDefectOf), so there is no case of none to describe.
        RequestAgentCertificate selected = choice.Selected!;

        TimeSpan remaining = selected.NotAfter - now.UtcDateTime;
        List<string> concerns = [];

        if (choice.IsExpiringWithin(now.UtcDateTime, thresholds.RequestAgentCertificateExpiryWarning))
        {
            concerns.Add(
                $"The Request Agent Certificate in use expires at {AcmeTimestamp.Format(selected.NotAfter)}. " +
                "Every Order for this Certificate Template fails once it has.");
        }

        if (choice.NewerWithUnreadableKey is RequestAgentCertificate newer)
        {
            concerns.Add(
                $"A newer Request Agent Certificate ({newer.Thumbprint}) is being passed over because its private " +
                "key cannot be read. An autoenrolled renewal rebuilds a key's permissions from the Certificate " +
                "Template, so a permission granted by hand is lost at each renewal: grant this ACME Server's " +
                "identity Read on that key, or set the permissions on the template that issues it.");
        }

        return new RequestAgentCertificateHealthDocument
        {
            CertificationAuthority = certificationAuthorityName,
            CertificateTemplate = template.Name,
            Status = concerns.Count is 0 ? HealthState.Healthy : HealthState.Degraded,
            Thumbprint = selected.Thumbprint,
            ExpiresAt = AcmeTimestamp.Format(selected.NotAfter),
            RemainingSeconds = (long)remaining.TotalSeconds,
            Detail = concerns.Count is 0 ? null : string.Join(" ", concerns),
        };
    }

    private DatabaseHealthDocument DescribeDatabase()
    {
        DatabaseCapacity? capacity = database.Current;
        DatabaseMeasurementFailure? failure = database.LastFailure;

        // The measurement is a query against the database, so its failure is the reachability
        // answer: unhealthy, because there is nothing the ACME Server does without the database.
        // A schema nobody has been able to check is unhealthy too: it may be one these binaries
        // must not run against (ADR 0029). The last measurement's numbers stay in the report,
        // marked with when they were taken.
        bool schemaUnchecked = schema.IsUnanswered;
        HealthState state = failure is not null || schemaUnchecked
            ? HealthState.Unhealthy
            : capacity is null || capacity.Level is not DatabaseCapacityLevel.Normal
                ? HealthState.Degraded
                : HealthState.Healthy;

        string? measurement = failure is not null
            ? $"The last measurement failed at {Timestamp(failure.At)}: {failure.Description}"
            : capacity is null
                ? "The database has not been measured yet; the first background cycle measures it."
                : null;
        string? schemaDetail = schemaUnchecked
            ? "The schema could not be checked yet; it is checked every background cycle until the database answers."
            : null;
        string[] details = [.. new[] { schemaDetail, measurement }.OfType<string>()];

        return new DatabaseHealthDocument
        {
            Status = state,
            Level = capacity?.Level.ToWireName(),
            UsedBytes = capacity?.Size.UsedBytes,
            LimitBytes = capacity?.LimitBytes,
            Percentage = capacity is null ? null : Math.Round(capacity.Percentage, 1),
            MeasuredAt = capacity is null ? null : AcmeTimestamp.Format(capacity.MeasuredAtUtc),
            Detail = details.Length is 0 ? null : string.Join(" ", details),
        };
    }

    private DiscoveryHealthDocument DescribeDiscovery(DiscoveryView view, HealthOptions thresholds)
    {
        int certificationAuthorities = view.CertificationAuthorities.Count;
        int publishedTemplates = view.ServableCount;
        List<PublishedTemplateHealthDocument> certificateTemplates = DescribeCertificateTemplates(view);

        if (view.LastRefreshedAt is not DateTimeOffset lastRefreshedAt)
        {
            return new DiscoveryHealthDocument
            {
                Status = HealthState.Unhealthy,
                CertificationAuthorities = certificationAuthorities,
                PublishedTemplates = publishedTemplates,
                Detail = "Active Directory has never been read successfully, so no Certificate Template can be served.",
                CertificateTemplates = certificateTemplates,
            };
        }

        // Measured on the monotonic clock: a clock set back neither hides a stale view nor makes
        // its age negative. The time it was read is shown as the clock said it then.
        TimeSpan age = clock.GetElapsedTime(view.LastRefreshedTimestamp);
        bool stale = thresholds.IsDiscoveryStale(age);

        // Nothing Servable is decided on the same fact the directory is refused on, so that
        // monitoring and the clients never disagree (ADR 0055). It outranks staleness: a stale
        // view that offers something is still serving, an empty one is not, whatever its age.
        if (view.OffersNoProfile)
        {
            return new DiscoveryHealthDocument
            {
                Status = HealthState.Unhealthy,
                LastRefreshedAt = Timestamp(lastRefreshedAt),
                AgeSeconds = (long)age.TotalSeconds,
                CertificationAuthorities = certificationAuthorities,
                PublishedTemplates = publishedTemplates,
                EnrollmentIdentity = view.EnrollmentIdentityAccount,
                EnrollmentIdentitySid = view.EnrollmentIdentitySid,
                Detail = "No Certificate Template is Servable, so the directory offers no profile and is refused. " +
                    "certificateTemplates names each one's defect.",
                CertificateTemplates = certificateTemplates,
            };
        }

        // Something is Servable here, so the table has rows.
        TemplateSelectionTable selection = view.SelectionTable;
        IReadOnlyList<TemplateSelectionWarning> selectionWarnings = [.. selection.Warnings(), .. issuedKeys.Warnings];

        return new DiscoveryHealthDocument
        {
            TemplateSelection =
            [
                .. selection.Entries.Select(entry => new TemplateSelectionRowDocument
                {
                    ExtendedKeyUsages = entry.ExtendedKeyUsages,
                    Key = entry.Key,
                    Outcome = entry.Outcome switch
                    {
                        TemplateSelectionOutcome.Selected => "selected",
                        TemplateSelectionOutcome.Ambiguous => "ambiguous",
                        _ => "noMatch",
                    },
                    CertificateTemplates = entry.CertificateTemplates,
                    Fallback = entry.Fallback,
                }),
            ],
            Warnings = selectionWarnings.Count is 0
                ? null
                : [.. selectionWarnings.Select(warning => new CertificationAuthorityWarningDocument { Warning = warning.Warning, Detail = warning.Detail })],
            Status = stale ? HealthState.Degraded : HealthState.Healthy,
            LastRefreshedAt = Timestamp(lastRefreshedAt),
            AgeSeconds = (long)age.TotalSeconds,
            CertificationAuthorities = certificationAuthorities,
            PublishedTemplates = publishedTemplates,
            EnrollmentIdentity = view.EnrollmentIdentityAccount,
            EnrollmentIdentitySid = view.EnrollmentIdentitySid,
            Detail = stale
                ? $"Active Directory was last read {age} ago, longer than the configured " +
                  $"{thresholds.DiscoveryStalenessThreshold}. The last known good view is being served."
                : null,
            CertificateTemplates = certificateTemplates,
        };
    }

    /// <summary>
    /// Every Published Template of the view, with the defect that stops one that is not Servable
    /// and what to change, in the words a client naming the template as its profile is given — so
    /// that the two never disagree.
    /// </summary>
    private static List<PublishedTemplateHealthDocument> DescribeCertificateTemplates(DiscoveryView view) =>
    [
        .. view.PublishedTemplates.Select(published => new PublishedTemplateHealthDocument
        {
            CertificationAuthority = published.CertificationAuthority.Name,
            CertificateTemplate = published.Template.Name,
            CertificateTemplateOid = published.Template.Oid,
            Servable = published.IsServable,
            Defect = published.Defect?.ToString(),
            Detail = published.Defect is ServabilityDefect stops
                ? ProfileProblems.Describe(
                    stops,
                    published.Template.Name,
                    published.Template.Key.StatedAlgorithm,
                    published.CertificationAuthority.Refused && published.CertificationAuthority.EnrollPermitted)
                : null,
            TemplateRevision = published.Template.MajorRevision,
            ValidityPeriodSeconds = Seconds(published.Template.ValidityPeriod),
            RenewalPeriodSeconds = Seconds(published.Template.OverlapPeriod),
        }),
    ];

    private IReadOnlyList<CertificationAuthorityHealthDocument> DescribeCertificationAuthorities(DiscoveryView view, DateTimeOffset now, HealthOptions thresholds)
    {
        // One entry per Certification Authority discovered, whether or not the last round reached it,
        // so that a Certification Authority appearing in the view and never being probed is not
        // silently absent from the report.
        var outcomes = reachability.Current
            .ToDictionary(outcome => outcome.Name, StringComparer.OrdinalIgnoreCase);
        bool revocationEnabled = revocation.CurrentValue.Enabled;
        string? stale = RoundStaleness(thresholds);

        return
        [
            .. view.CertificationAuthorities.Select(certificationAuthority =>
                Describe(
                    certificationAuthority,
                    [.. view.PublishedTemplates.Where(published => ReferenceEquals(published.CertificationAuthority, certificationAuthority))],
                    outcomes.GetValueOrDefault(certificationAuthority.Name),
                    revocationEnabled,
                    stale,
                    now.UtcDateTime)),
        ];

        // A Certification Authority that Refused was reached, and is healthy: taking one into
        // maintenance is deliberate, and its Published Templates carry the defect (ADR 0061).
        // The administration interface is looked at only while revocation is enabled, and its failure
        // degrades without taking the Certification Authority out of service: issuance does not use it (ADR 0004).
        // A round that has not completed for longer than the threshold makes every answer the last
        // one, however good it was, so every entry is degraded and says why (ADR 0028).
        static CertificationAuthorityHealthDocument Describe(
            Domain.Directory.CertificationAuthority certificationAuthority,
            IReadOnlyList<JudgedPublishedTemplate> publishedTemplates,
            CertificationAuthorityReachability? outcome,
            bool revocationEnabled,
            string? stale,
            DateTime now)
        {
            string? administration = revocationEnabled ? AdministrationDetail(outcome) : null;
            string? answer = outcome?.Answer switch
            {
                null => "The Certification Authority has not been probed yet; the first background cycle probes it.",
                ReachabilityAnswer.Unreachable => $"The Certification Authority could not be reached: {outcome.Failure}",
                ReachabilityAnswer.Refused =>
                    "The Certification Authority was reached and refuses to let this ACME Server request certificates; " +
                    $"none of its Certificate Templates is served there. It said: {outcome.Failure}",
                _ => null,
            };

            string detail = string.Join(' ', new[] { stale, answer, administration }.OfType<string>());

            return new()
            {
                Name = certificationAuthority.Name,
                Status = outcome?.IsReachable is true && administration is null && stale is null ? HealthState.Healthy : HealthState.Degraded,
                ProbedAt = outcome is null ? null : Timestamp(outcome.ProbedAt),
                Detail = detail.Length is 0 ? null : detail,
                Warnings = WarningsOf(certificationAuthority, publishedTemplates, now),
            };
        }
    }

    /// <summary>
    /// What every Certification Authority entry says while no probe round has completed for longer
    /// than three probe intervals plus three call deadlines, the longest a healthy round with one
    /// hung Certification Authority can take (the enumeration and both probes, one after another).
    /// The round's own time is judged, not each entry's, which a submission's correction moves for
    /// one Certification Authority alone. Null while the rounds keep up, and before the first one,
    /// which the entries already say. The round's age is measured on the monotonic clock, so that a
    /// clock set back does not hold the verdict off; its time is shown as the clock said it then.
    /// </summary>
    private string? RoundStaleness(HealthOptions thresholds)
    {
        TimeSpan threshold = CertificationAuthorityReachabilityWorkUnit.RoundStalenessThreshold(thresholds.CertificationAuthorityProbeInterval);

        if (reachability.LastProbedAt is not DateTimeOffset lastProbedAt)
        {
            return null;
        }

        TimeSpan age = clock.GetElapsedTime(reachability.LastProbedTimestamp);

        if (age <= threshold)
        {
            return null;
        }

        return string.Create(
            CultureInfo.InvariantCulture,
            $"No probe round has completed since {lastProbedAt:u} ({Whole(age)} ago, longer than {threshold}): the discovery cycle has not finished a round since then. The answer shown is the last round's and may no longer hold.");
    }

    private static List<CertificationAuthorityWarningDocument>? WarningsOf(
        Domain.Directory.CertificationAuthority certificationAuthority,
        IReadOnlyList<JudgedPublishedTemplate> publishedTemplates,
        DateTime now)
    {
        List<CertificationAuthorityWarningDocument> warnings = [];

        if (certificationAuthority.IsRoot)
        {
            warnings.Add(s_rootWarning);
        }

        foreach (JudgedPublishedTemplate published in publishedTemplates)
        {
            if (CertificateShortening.Shortens(published, now))
            {
                // Shortens only where the Certification Authority's expiry is known.
                warnings.Add(TruncationWarningOf(published.Template, certificationAuthority.CertificateNotAfterUtc!.Value));
            }
        }

        return warnings.Count is 0 ? null : warnings;
    }

    /// <summary>
    /// A Servable template whose validity plus its Renewal Period reaches past the Certification
    /// Authority's own expiry (ADR 0012). AD CS issues nothing past that date, so certificates from
    /// the template come out shorter than it says, and soon shorter than its Renewal Period; the
    /// Renewal Window then falls halfway through each one's real life. Named here because the
    /// cause is the Certification Authority's certificate, which nothing else in the report shows.
    /// </summary>
    private static CertificationAuthorityWarningDocument TruncationWarningOf(CertificateTemplate template, DateTime expiresAt)
    {
        return new CertificationAuthorityWarningDocument
        {
            Warning = "CertificationAuthorityCertificateExpiresWithinTemplateLifetime",
            Detail =
                $"The Certification Authority's own certificate expires at {AcmeTimestamp.Format(expiresAt)}, sooner than " +
                $"Certificate Template '{template.Name}' issues for plus its renewal period. The Certification Authority " +
                "issues no certificate past its own expiry, so certificates from this template come out shorter than the " +
                "template says, and a certificate shortened to less than twice the renewal period is renewed halfway " +
                "through its life instead. Renew the Certification Authority's certificate while its remaining " +
                "lifetime is still longer than the template's validity period plus its renewal period.",
        };
    }

    /// <summary>
    /// A root issuing directly is a single-tier PKI, which is supported, but discouraged (ADR 0078). It is a
    /// warning and not a state: the Certification Authority serves, and the administrator is told what the design costs.
    /// </summary>
    private static readonly CertificationAuthorityWarningDocument s_rootWarning = new()
    {
        Warning = "IssuingCertificationAuthorityIsRoot",
        Detail =
            "The Certification Authority's own certificate is self-signed: it is a root issuing certificates directly, " +
            "a single-tier PKI, which is supported, but discouraged. It serves, and the chain it delivers is the " +
            "certificate and the root. But the root's private key is online on the Certification Authority, and " +
            "the Certification Authority cannot be revoked: if its key is compromised, every relying party has to " +
            "replace the root it trusts. Issue from a subordinate Certification Authority under an offline root.",
    };

    private static string? AdministrationDetail(CertificationAuthorityReachability? outcome) =>
        outcome?.AdministrationFailure is string failure
            ? outcome.AdministrationDenied
                ? "Revocation is enabled, but the Certification Authority answered and refused this ACME Server's identity its " +
                  "administration interface: the identity lacks 'Issue and Manage Certificates' there, so revoking a " +
                  "certificate will fail. Grant that right on the Certification Authority's Security tab (not 'Manage CA'). " +
                  $"It said: {failure}"
                : "Revocation is enabled, but the Certification Authority's administration interface could not be used, so " +
                  "revoking a certificate there will fail. Revocation goes over RPC on named pipes, TCP port 445, which issuance " +
                  $"does not use and a firewall may block: open it from this host to the Certification Authority. It said: {failure}"
            : null;

    /// <summary>
    /// Whether this host can revoke, as <see cref="AdministrationLibraryCheck"/> last found it:
    /// healthy while revocation is off, without a check; degraded while it is on and the AD CS
    /// administration library cannot be loaded, or has not been tried yet (ADR 0015). Never
    /// unhealthy, since issuance does not use the library.
    /// </summary>
    private RevocationHealthDocument DescribeRevocation()
    {
        if (!revocation.CurrentValue.Enabled)
        {
            return new RevocationHealthDocument { Status = HealthState.Healthy, Enabled = false };
        }

        if (administrationLibrary.Current is not AdministrationLibraryState checkedState)
        {
            return new RevocationHealthDocument
            {
                Status = HealthState.Degraded,
                Enabled = true,
                Detail = "Whether this host can revoke has not been checked yet; the start and every reload of the revocation settings check it.",
            };
        }

        return new RevocationHealthDocument
        {
            Status = checkedState.Failure is null ? HealthState.Healthy : HealthState.Degraded,
            Enabled = true,
            CheckedAt = Timestamp(checkedState.CheckedAt),
            Detail = checkedState.Failure is string failure
                ? "Revocation is enabled, but the AD CS administration library (certadm.dll, part of Windows Server) cannot be " +
                  "loaded on this host, so no certificate can be revoked: revokeCert is refused with revocationUnavailable, and a " +
                  "certificate the ACME Server rejects itself is left for revocation by hand. Run the ACME Server on Windows " +
                  $"Server, or set Acme:Revocation:Enabled to false. Admin Event 6393 was written. It said: {failure}"
                : null,
        };
    }

    /// <summary>
    /// The Validation engine, as the background cycle last measured its queue
    /// (<see cref="ValidationEngineCheck"/>). Degraded while Challenges are overdue or the queue
    /// cannot be read, and before the first measurement, which the start takes; never unhealthy,
    /// since everything but the proof of new Authorizations still works.
    /// </summary>
    private ValidationHealthDocument DescribeValidation()
    {
        if (validation.Current is not ValidationEngineMeasurement measured)
        {
            return new ValidationHealthDocument
            {
                Status = HealthState.Degraded,
                State = ValidationEngineStates.NotMeasured,
                Detail = "The Validation queue has not been measured yet; the start and every background cycle measure it.",
            };
        }

        ValidationHealthDocument document = new()
        {
            Status = HealthState.Healthy,
            State = measured.State,
            MeasuredAt = Timestamp(measured.MeasuredAt),
            ThresholdSeconds = (long)measured.Threshold.TotalSeconds,
            OverdueChallenges = measured.OverdueChallenges,
            OldestDueAt = Timestamp(measured.OldestDueAt),
            QueueUnreadableSince = Timestamp(measured.QueueUnreadableSince),
        };

        return measured.State switch
        {
            ValidationEngineStates.QueueUnreadable => document with
            {
                Status = HealthState.Degraded,
                Detail = "The Validation queue could not be read for longer than the threshold, so no Challenge is being attempted: " +
                    $"{measured.QueueFailure} Check the database; Admin Event 6421 was written.",
            },
            ValidationEngineStates.Stalled => document with
            {
                Status = HealthState.Degraded,
                Detail = "Challenges have been due for longer than the sum of the retry delays plus the background interval: the " +
                    "Validation engine is not attempting them, so Orders are not becoming ready. A backlog left while the ACME " +
                    "Server was stopped clears once it is worked off; otherwise see the Diagnostic Log. Admin Event 6420 was written.",
            },
            _ => document,
        };
    }

    private SinkHealthDocument DescribeAuditSink() =>
        DescribeSink(logging.AuditSink, problem: null);

    /// <summary>
    /// The Diagnostic Log, whose directory can be the thing at fault: a sink that could not open
    /// its file writes nowhere and reports every write a success, so the startup check's verdict
    /// is carried here beside the write outcomes rather than left to them.
    /// </summary>
    private SinkHealthDocument DescribeDiagnosticLog() =>
        DescribeSink(logging.DiagnosticLog, logging.DiagnosticLogDirectoryProblem);

    private static SinkHealthDocument DescribeSink(SinkHealth sink, string? problem)
    {
        problem ??= sink.IsDegraded ? sink.LastFailure : null;

        return new SinkHealthDocument
        {
            Status = problem is null ? HealthState.Healthy : HealthState.Degraded,
            LastSucceededAt = Timestamp(sink.LastSucceededAt),
            LastFailedAt = Timestamp(sink.LastFailedAt),

            // Nothing written yet is not a fault: a sink is reported on what its writes did, and
            // no write has failed. Said in words, so that an empty report is not read as proof.
            Detail = problem ?? (sink.HasNeverWritten ? "Nothing has been written through this sink yet." : null),
        };
    }

    /// <summary>
    /// The Admin channel: whether it is registered and enabled, asked of the Event Log service at
    /// request time as the audit channel's occupancy is, and whether the last Admin Event written to
    /// it failed. A provider that is not registered at all is <c>auditSink</c>'s finding as well.
    /// </summary>
    private AdminChannelHealthDocument DescribeAdminChannel()
    {
        long failedWrites = adminEvents.FailedWrites;
        string? registration;

        try
        {
            AuditChannelRegistrationStatus status = auditChannel.InspectAdminChannel();
            registration = status.IsUsable ? null : $"The Admin channel is not usable: {status.Describe()}.";
        }
        catch (Exception exception)
        {
            registration = $"The Admin channel's registration could not be read: {exception.Message}";
        }

        string? write = adminEvents.LastWriteFailure is string failure
            ? $"The last Admin Event could not be written: {failure}"
            : null;
        string[] problems = [.. new[] { registration, write }.OfType<string>()];

        return new AdminChannelHealthDocument
        {
            Status = problems.Length is 0 ? HealthState.Healthy : HealthState.Degraded,
            FailedWrites = failedWrites,
            Detail = problems.Length is 0
                ? null
                : string.Join(" ", problems) + " Conditions an administrator must act on are not reaching the channel; " +
                  "the User Guide chapter Admin Events says how to register and enable it.",
        };
    }

    private AuditChannelHealthDocument DescribeAuditChannel(DateTimeOffset now, HealthOptions thresholds)
    {
        long minimum = (long)thresholds.AuditChannelMinimumRetention.TotalSeconds;
        AuditChannelOccupancy occupancy;

        try
        {
            occupancy = auditChannel.InspectOccupancy();
        }
        catch (Exception exception)
        {
            return new AuditChannelHealthDocument
            {
                Status = HealthState.Degraded,
                MinimumRetentionSeconds = minimum,
                Detail = $"The channel's occupancy could not be read: {exception.Message}",
            };
        }

        AuditChannelHealthDocument channel = new()
        {
            Status = HealthState.Healthy,
            MinimumRetentionSeconds = minimum,
            UsedBytes = occupancy.UsedBytes,
            MaximumBytes = occupancy.MaximumBytes,
        };

        if (occupancy.OldestEventWrittenAt is not DateTimeOffset oldest)
        {
            return channel with { Detail = "The channel holds no Audit Events yet." };
        }

        TimeSpan retention = Whole(now - oldest);
        channel = channel with { OldestEventAt = Timestamp(oldest), RetentionSeconds = (long)retention.TotalSeconds };

        if (!occupancy.IsUnderWrapPressure(retention, thresholds.AuditChannelMinimumRetention))
        {
            return channel;
        }

        return channel with
        {
            Status = HealthState.Degraded,
            Detail =
                $"The channel is full at {occupancy.UsedBytes} of {occupancy.MaximumBytes} bytes and reaches back " +
                $"only {retention}, less than the configured {thresholds.AuditChannelMinimumRetention}: it is too " +
                "small for the rate Audit Events are being written at, and the oldest are being discarded " +
                "unannounced. Enlarge it from an elevated prompt, to twice its size with " +
                $"wevtutil sl {AuditChannel.ChannelName} /ms:{occupancy.MaximumBytes * 2}; " +
                "the chapter The audit channel in the User Guide says how large it should be.",
        };
    }

    private static HealthState Worst(IEnumerable<HealthState> states) => states.Max();

    /// <summary>Durations are reported to the second: a report is read by a person, and the fraction is noise.</summary>
    private static TimeSpan Whole(TimeSpan duration) => TimeSpan.FromSeconds((long)duration.TotalSeconds);

    private static long? Seconds(TimeSpan? duration) => duration is TimeSpan value ? (long)value.TotalSeconds : null;

    private static string Timestamp(DateTimeOffset at) => AcmeTimestamp.Format(at.UtcDateTime);

    private static string? Timestamp(DateTimeOffset? at) => at is DateTimeOffset moment ? Timestamp(moment) : null;
}
