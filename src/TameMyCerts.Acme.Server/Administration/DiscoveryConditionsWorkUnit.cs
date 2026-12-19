using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Ports;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Health;
using TameMyCerts.Acme.Server.Revocation;

namespace TameMyCerts.Acme.Server.Administration;

/// <summary>
/// Measures, every background cycle, the conditions of Active Directory, the Certification
/// Authorities and the Certificate Templates they serve that an administrator must act on, and
/// reports them to the flood control, which writes their Admin Events (ADR 0009).
/// </summary>
/// <remarks>
/// <para>
/// Nothing is measured afresh: each condition is read from what discovery, the probes and the
/// submissions already know, the same facts the Readiness Report is composed of, so the two never
/// disagree. The unit runs in the background cycle rather than in the discovery cycle, whose units
/// run side by side with the refresh, so that it reads each view once it is in place; the background
/// cycle runs at least as often as the directory is refreshed, so every view is judged, the first
/// after install included.
/// </para>
/// <para>
/// A Published Template is reported as no longer Servable only once it has been seen Servable:
/// most templates a Certification Authority publishes were never meant for ACME clients. That it
/// was is kept in the database (<see cref="ServedCertificateTemplate"/>), so that after a restart,
/// and on every node of a farm, one that is still not Servable is written again, and cleared once
/// it is. While the database cannot be read, what this process has seen decides, and what it saw
/// is recorded once the database answers again.
/// </para>
/// </remarks>
public sealed partial class DiscoveryConditionsWorkUnit : IBackgroundWorkUnit
{
    private readonly ProfileCatalog _profiles;
    private readonly CertificationAuthorityReachabilityMonitor _reachability;
    private readonly ICertificationAuthorityClient _certificationAuthorityClient;
    private readonly IOptionsMonitor<HealthOptions> _health;
    private readonly IOptionsMonitor<RevocationOptions> _revocation;
    private readonly CorrelationContext _correlation;
    private readonly TimeProvider _clock;
    private readonly IServiceScopeFactory _scopes;
    private readonly ILogger<DiscoveryConditionsWorkUnit> _logger;

    private readonly AdminConditionTracker _directory;
    private readonly AdminConditionTracker _enrollmentIdentity;
    private readonly AdminConditionTracker _defaultTemplate;
    private readonly AdminConditionTracker _ambiguousRows;
    private readonly AdminConditionTracker _publishedTemplates;
    private readonly AdminConditionTracker _unreachable;
    private readonly AdminConditionTracker _templatesUnreachable;
    private readonly AdminConditionTracker _revocationUnusable;
    private readonly AdminConditionTracker _refusesRequests;
    private readonly AdminConditionTracker _shortened;
    private readonly AdminConditionTracker _roots;
    private readonly AdminConditionTracker _sharedNames;

    // The Published Templates known to have been served: read from the database, or seen Servable by this process.
    private readonly HashSet<ServedCertificateTemplate> _served = [];

    // Those this process has seen Servable that the database does not hold yet.
    private readonly HashSet<ServedCertificateTemplate> _unrecorded = [];

    /// <summary>Creates the unit; one for the process.</summary>
    public DiscoveryConditionsWorkUnit(
        ProfileCatalog profiles,
        CertificationAuthorityReachabilityMonitor reachability,
        ICertificationAuthorityClient certificationAuthorityClient,
        AdminConditionTrackers conditions,
        IOptionsMonitor<HealthOptions> health,
        IOptionsMonitor<RevocationOptions> revocation,
        CorrelationContext correlation,
        TimeProvider clock,
        IServiceScopeFactory scopes,
        ILogger<DiscoveryConditionsWorkUnit> logger)
    {
        _profiles = profiles;
        _reachability = reachability;
        _certificationAuthorityClient = certificationAuthorityClient;
        _health = health;
        _revocation = revocation;
        _correlation = correlation;
        _clock = clock;
        _scopes = scopes;
        _logger = logger;

        // Where discovery or the probes know when a condition began, its finding says so; the
        // others began when first found.
        var reported = AdminConditionPolicy.ClearOnAbsenceSince(AdminConditionCount.SinceReported);

        _directory = conditions.Track(reported, StringComparer.Ordinal, AdminEvents.ActiveDirectoryUnreadable, AdminEvents.ActiveDirectoryUnreadableTooLong);
        _enrollmentIdentity = conditions.Track(AdminConditionPolicy.ClearOnAbsence, StringComparer.Ordinal, AdminEvents.EnrollmentIdentityUnresolved);
        _defaultTemplate = conditions.Track(AdminConditionPolicy.ClearOnAbsence, StringComparer.Ordinal, AdminEvents.NoCertificateTemplateServable, AdminEvents.NoDefaultCertificateTemplate, AdminEvents.DefaultCertificateTemplateAmbiguous);
        _ambiguousRows = conditions.Track(AdminConditionPolicy.ClearOnAbsence, StringComparer.Ordinal, AdminEvents.TemplateSelectionAmbiguous);
        _publishedTemplates = conditions.Track(AdminConditionPolicy.ClearOnAbsence, StringComparer.Ordinal, AdminEvents.PublishedTemplateNoLongerServable);
        _unreachable = conditions.Track(reported, StringComparer.Ordinal, AdminEvents.CertificationAuthorityCannotBeReached);
        _templatesUnreachable = conditions.Track(AdminConditionPolicy.ClearOnAbsence, StringComparer.Ordinal, AdminEvents.CertificateTemplateUnreachable);
        _revocationUnusable = conditions.Track(reported, StringComparer.Ordinal, AdminEvents.RevocationPermissionMissing, AdminEvents.RevocationPathBlocked);
        _refusesRequests = conditions.Track(AdminConditionPolicy.ClearOnAbsence, StringComparer.Ordinal, AdminEvents.CertificationAuthorityRefusesRequests);
        _shortened = conditions.Track(AdminConditionPolicy.ClearOnAbsence, StringComparer.Ordinal, AdminEvents.CertificatesShortenedByCertificationAuthorityExpiry);
        _roots = conditions.Track(AdminConditionPolicy.ClearOnAbsence, StringComparer.Ordinal, AdminEvents.IssuingCertificationAuthorityIsRoot);
        _sharedNames = conditions.Track(AdminConditionPolicy.ClearOnAbsence, StringComparer.Ordinal, AdminEvents.CertificationAuthorityNameShared);
    }

    /// <inheritdoc/>
    public string Name => "Admin Event discovery conditions";

    /// <inheritdoc/>
    public async Task<BackgroundWorkUnitRun> RunAsync(CancellationToken cancellationToken)
    {
        DateTimeOffset now = _clock.GetUtcNow();

        // One view for the run: every condition is measured on the same refresh, and so is what
        // discovery says about the refreshes themselves.
        DiscoveryView view = _profiles.Current;

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        await LearnServedAsync(view, cancellationToken).ConfigureAwait(false);

        _directory.Measured(DirectoryFindings(view));
        _enrollmentIdentity.Measured(EnrollmentIdentityFindings(view, now));
        _defaultTemplate.Measured(DefaultTemplateFindings(view, now));
        _ambiguousRows.Measured(AmbiguousRowFindings(view, now));
        _publishedTemplates.Measured(PublishedTemplateFindings(view, now));
        _unreachable.Measured(UnreachableFindings());
        _templatesUnreachable.Measured(TemplateUnreachableFindings(view, now));
        _revocationUnusable.Measured(RevocationFindings());
        _refusesRequests.Measured(RefusesRequestsFindings(view, now));
        _shortened.Measured(ShortenedFindings(view, now));
        _roots.Measured(RootFindings(view, now));
        _sharedNames.Measured(SharedNameFindings(now));

        return BackgroundWorkUnitRun.Ran;
    }

    /// <summary>
    /// Adds the Published Templates Servable in this view to those known to have been served, reads
    /// those the database holds, recorded before a restart or by another node, and records there
    /// those it does not hold yet. A database that cannot be read or written leaves what this
    /// process has seen to decide, and what it has not recorded is tried again next cycle.
    /// </summary>
    private async Task LearnServedAsync(DiscoveryView view, CancellationToken cancellationToken)
    {
        foreach (JudgedPublishedTemplate published in view.PublishedTemplates.Where(published => published.IsServable))
        {
            ServedCertificateTemplate served = new(published.CertificationAuthority.Name, published.Template.Oid);

            if (_served.Add(served))
            {
                _unrecorded.Add(served);
            }
        }

        try
        {
            await using AsyncServiceScope scope = _scopes.CreateAsyncScope();
            ServedCertificateTemplateStore store = scope.ServiceProvider.GetRequiredService<ServedCertificateTemplateStore>();

            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            IReadOnlyList<ServedCertificateTemplate> recorded = await store.AllAsync(cancellationToken).ConfigureAwait(false);
            _served.UnionWith(recorded);
            _unrecorded.ExceptWith(recorded);

            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await store.AddAsync([.. _unrecorded], cancellationToken).ConfigureAwait(false);
            // Stryker disable once Statement: no row is ever deleted, so the next run reads these back and ExceptWith above drops them before anything is added
            _unrecorded.Clear();
        }
        catch (Exception exception) when (!cancellationToken.IsCancellationRequested)
        {
            // The database's own measurement reports it unreachable; the other conditions are
            // measured all the same.
            LogServedUnknown(_logger, exception);
        }
    }

    private IEnumerable<AdminConditionFound> DirectoryFindings(DiscoveryView view)
    {
        if (view.RefreshFailure is not DiscoveryRefreshFailure failure)
        {
            yield break;
        }

        // No view at all is as bad as one too old to trust: nothing, or nothing current, is served.
        // The view's age is measured on the monotonic clock, which a clock set back does not move.
        TimeSpan? age = view.LastRefreshedAt is null ? null : _clock.GetElapsedTime(view.LastRefreshedTimestamp);
        bool tooLong = _health.CurrentValue.IsDiscoveryStale(age);
        AdminEventDefinition raising = tooLong ? AdminEvents.ActiveDirectoryUnreadableTooLong : AdminEvents.ActiveDirectoryUnreadable;

        yield return Found(
            nameof(AdminEvents.ActiveDirectoryUnreadable),
            failure.Since,
            Event(raising, failure.Reason, Timestamp(view.LastRefreshedAt)),
            Event(AdminEvents.ActiveDirectoryReadable));
    }

    private IEnumerable<AdminConditionFound> EnrollmentIdentityFindings(DiscoveryView view, DateTimeOffset now)
    {
        if (view.EnrollmentIdentityUnresolved is not string reason)
        {
            yield break;
        }

        yield return Found(
            nameof(AdminEvents.EnrollmentIdentityUnresolved),
            now,
            Event(AdminEvents.EnrollmentIdentityUnresolved, reason),
            Event(AdminEvents.EnrollmentIdentityResolved));
    }

    private IEnumerable<AdminConditionFound> DefaultTemplateFindings(DiscoveryView view, DateTimeOffset now)
    {
        // Before the first view, nothing can be offered; 6102 says why.
        if (view.LastRefreshedAt is null)
        {
            yield break;
        }

        const string condition = "DefaultCertificateTemplate";
        AdminConditionEvent clearing = Event(AdminEvents.DefaultCertificateTemplateSelected);

        if (view.OffersNoProfile)
        {
            yield return Found(condition, now, Event(AdminEvents.NoCertificateTemplateServable), clearing);

            yield break;
        }

        TemplateSelectionEntry[] defaults = [.. view.SelectionTable.Entries.Where(entry => entry.IsDefault)];

        if (defaults.FirstOrDefault(entry => entry.Outcome is TemplateSelectionOutcome.Ambiguous) is TemplateSelectionEntry tied)
        {
            yield return Found(
                condition,
                now,
                Event(AdminEvents.DefaultCertificateTemplateAmbiguous, string.Join(' ', tied.CertificateTemplates)),
                clearing);
        }
        else if (!defaults.Any(entry => entry.Outcome is TemplateSelectionOutcome.Selected))
        {
            yield return Found(condition, now, Event(AdminEvents.NoDefaultCertificateTemplate), clearing);
        }
    }

    private IEnumerable<AdminConditionFound> AmbiguousRowFindings(DiscoveryView view, DateTimeOffset now)
    {
        // A tie in a default row is 6108's; the rows a client reaches by asking for other usages are these.
        foreach (TemplateSelectionEntry tied in view.SelectionTable.Entries
            .Where(entry => !entry.IsDefault && entry.Outcome is TemplateSelectionOutcome.Ambiguous))
        {
            yield return Found(
                AdminEventDefinition.ConditionKey(nameof(AdminEvents.TemplateSelectionAmbiguous), string.Join(' ', tied.ExtendedKeyUsages), tied.Key),
                now,
                Event(AdminEvents.TemplateSelectionAmbiguous, tied.UsageText, tied.KeyPhrase, string.Join(' ', tied.CertificateTemplates)),
                Event(AdminEvents.TemplateSelectionResolved, tied.UsageText, tied.KeyPhrase));
        }
    }

    private List<AdminConditionFound> PublishedTemplateFindings(DiscoveryView view, DateTimeOffset now)
    {
        List<AdminConditionFound> findings = [];

        foreach (JudgedPublishedTemplate published in view.PublishedTemplates)
        {
            string certificationAuthority = published.CertificationAuthority.Name;
            string template = published.Template.Name;

            if (published.Defect is not ServabilityDefect defect
                || !_served.Contains(new ServedCertificateTemplate(certificationAuthority, published.Template.Oid)))
            {
                continue;
            }

            findings.Add(Found(
                AdminEventDefinition.ConditionKey(nameof(AdminEvents.PublishedTemplateNoLongerServable), certificationAuthority, template),
                now,
                Event(AdminEvents.PublishedTemplateNoLongerServable, certificationAuthority, template, defect.ToString()),
                Event(AdminEvents.PublishedTemplateServableAgain, certificationAuthority, template)));
        }

        return findings;
    }

    private IEnumerable<AdminConditionFound> UnreachableFindings()
    {
        foreach (CertificationAuthorityReachability outcome in _reachability.Current.Where(outcome => outcome.Answer is ReachabilityAnswer.Unreachable))
        {
            // The monitor knows when the outage began; an outcome read just before a round replaced it
            // falls back to its own time. An unreachable outcome always says why.
            yield return Found(
                AdminEventDefinition.ConditionKey(nameof(AdminEvents.CertificationAuthorityCannotBeReached), outcome.Name),
                _reachability.UnreachableSince(outcome.Name).GetValueOrDefault(outcome.ProbedAt),
                Event(AdminEvents.CertificationAuthorityCannotBeReached, outcome.Name, outcome.Failure!),
                Event(AdminEvents.CertificationAuthorityCanBeReached, outcome.Name));
        }
    }

    private IEnumerable<AdminConditionFound> TemplateUnreachableFindings(DiscoveryView view, DateTimeOffset now)
    {
        // A Servable template whose every Servable publisher is known unreachable can be issued from nowhere.
        IEnumerable<IGrouping<string, Domain.Directory.CertificationAuthority>> publishers = view.PublishedTemplates
            .Where(published => published.IsServable)
            .GroupBy(published => published.Template.Name, published => published.CertificationAuthority, StringComparer.OrdinalIgnoreCase);

        foreach (IGrouping<string, Domain.Directory.CertificationAuthority> template in publishers)
        {
            if (!template.All(certificationAuthority => _reachability.IsKnownUnreachable(certificationAuthority.Name)))
            {
                continue;
            }

            yield return Found(
                AdminEventDefinition.ConditionKey(nameof(AdminEvents.CertificateTemplateUnreachable), template.Key),
                now,
                Event(AdminEvents.CertificateTemplateUnreachable, template.Key, string.Join(' ', template.Select(certificationAuthority => certificationAuthority.Name))),
                Event(AdminEvents.CertificateTemplateReachable, template.Key));
        }
    }

    private IEnumerable<AdminConditionFound> RevocationFindings()
    {
        // The interface is probed only while revocation is enabled, and a report from before it was
        // turned off is no longer read, as the Readiness Report does not.
        if (!_revocation.CurrentValue.Enabled)
        {
            yield break;
        }

        foreach (CertificationAuthorityReachability outcome in _reachability.Current)
        {
            if (outcome.AdministrationFailure is not string failure)
            {
                continue;
            }

            AdminEventDefinition raising = outcome.AdministrationDenied ? AdminEvents.RevocationPermissionMissing : AdminEvents.RevocationPathBlocked;

            yield return Found(
                AdminEventDefinition.ConditionKey("RevocationUnusable", outcome.Name),
                _reachability.AdministrationUnusableSince(outcome.Name).GetValueOrDefault(outcome.ProbedAt),
                Event(raising, outcome.Name, failure),
                Event(AdminEvents.RevocationUsable, outcome.Name));
        }
    }

    private IEnumerable<AdminConditionFound> RefusesRequestsFindings(DiscoveryView view, DateTimeOffset now)
    {
        foreach (Domain.Directory.CertificationAuthority certificationAuthority in view.CertificationAuthorities.Where(certificationAuthority => !certificationAuthority.GrantsEnroll))
        {
            // Which of the two sources denies is said, since the remedy differs (ADR 0061).
            string reason = certificationAuthority.EnrollPermitted
                ? "the Certification Authority refused when it was last asked, although the copy of its permissions in the directory grants it"
                : "the Enroll permission (Request Certificates) on the Certification Authority is not granted to the Enrollment Identity";

            yield return Found(
                AdminEventDefinition.ConditionKey(nameof(AdminEvents.CertificationAuthorityRefusesRequests), certificationAuthority.Name),
                now,
                Event(AdminEvents.CertificationAuthorityRefusesRequests, certificationAuthority.Name, reason),
                Event(AdminEvents.CertificationAuthorityAcceptsRequests, certificationAuthority.Name));
        }
    }

    private IEnumerable<AdminConditionFound> ShortenedFindings(DiscoveryView view, DateTimeOffset now)
    {
        foreach (JudgedPublishedTemplate published in view.PublishedTemplates
            .Where(published => CertificateShortening.Shortens(published, now.UtcDateTime)))
        {
            string certificationAuthority = published.CertificationAuthority.Name;
            string template = published.Template.Name;

            // Shortens only where the Certification Authority's expiry is known.
            string expiresAt = EventFieldValues.Timestamp(published.CertificationAuthority.CertificateNotAfterUtc!.Value);

            yield return Found(
                AdminEventDefinition.ConditionKey(nameof(AdminEvents.CertificatesShortenedByCertificationAuthorityExpiry), certificationAuthority, template),
                now,
                Event(AdminEvents.CertificatesShortenedByCertificationAuthorityExpiry, certificationAuthority, template, expiresAt),
                Event(AdminEvents.CertificatesNoLongerShortened, certificationAuthority, template));
        }
    }

    private IEnumerable<AdminConditionFound> RootFindings(DiscoveryView view, DateTimeOffset now)
    {
        foreach (Domain.Directory.CertificationAuthority certificationAuthority in view.CertificationAuthorities.Where(certificationAuthority => certificationAuthority.IsRoot))
        {
            yield return Found(
                AdminEventDefinition.ConditionKey(nameof(AdminEvents.IssuingCertificationAuthorityIsRoot), certificationAuthority.Name),
                now,
                Event(AdminEvents.IssuingCertificationAuthorityIsRoot, certificationAuthority.Name),
                Event(AdminEvents.IssuingCertificationAuthorityNoLongerRoot, certificationAuthority.Name));
        }
    }

    private IEnumerable<AdminConditionFound> SharedNameFindings(DateTimeOffset now)
    {
        foreach (CertificationAuthorityNameCollision collision in _certificationAuthorityClient.NameCollisions)
        {
            yield return Found(
                AdminEventDefinition.ConditionKey(nameof(AdminEvents.CertificationAuthorityNameShared), collision.Name),
                now,
                Event(AdminEvents.CertificationAuthorityNameShared, collision.Name, string.Join(' ', collision.CertificationAuthorities)),
                Event(AdminEvents.CertificationAuthorityNameNoLongerShared, collision.Name));
        }
    }

    /// <summary>A condition found present, which began at <paramref name="since"/>, with the events that begin and end it.</summary>
    private static AdminConditionFound Found(string condition, DateTimeOffset since, AdminConditionEvent raising, AdminConditionEvent clearing) =>
        new(new AdminConditionFact(condition) { Since = since }, _ => raising, _ => clearing);

    /// <summary>An event of this run, with its own fields.</summary>
    private AdminConditionEvent Event(AdminEventDefinition definition, params string[] values) =>
        new(definition, _correlation.Current, [], values);

    private static string Timestamp(DateTimeOffset? at) =>
        at is DateTimeOffset moment ? EventFieldValues.Timestamp(moment.UtcDateTime) : AdminFieldValues.NotApplicable;

    [LoggerMessage(Level = LogLevel.Warning, Message = "The Published Templates served before could not be read or recorded; those this process has seen Servable decide until the database answers.")]
    private static partial void LogServedUnknown(ILogger logger, Exception exception);
}
