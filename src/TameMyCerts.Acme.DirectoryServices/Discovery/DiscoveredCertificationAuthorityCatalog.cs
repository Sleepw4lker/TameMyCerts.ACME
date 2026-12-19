using System.Globalization;
using System.Security.Principal;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.DirectoryServices.Ports;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Ports;

namespace TameMyCerts.Acme.DirectoryServices.Discovery;

/// <summary>
/// The catalog as discovered from Active Directory: the last known good view, replaced whole on
/// each successful refresh, with what the Certification Authorities themselves answered laid over
/// it.
/// </summary>
/// <remarks>
/// <para>
/// A domain controller outage must not take issuance down with it. A refresh that cannot read the
/// directory keeps the view it has and says so prominently in the Diagnostic Log; the age of the
/// view is what a health check reports as discovery staleness.
/// </para>
/// <para>
/// A Published Template becoming or ceasing to be Servable is an Audit Event (ADR 0009), and this
/// is where the view changes hands, so this is where it is written: once per transition, after
/// the new view is in place. Ceasing is a Warning and becoming is Information — losing one is
/// more likely a fault, gaining one more likely intended. A Published Template that arrives not
/// Servable is no transition and gets no Audit Event; it is noted once in the Diagnostic Log with
/// its defect, and the Readiness Report carries the defect for as long as it lasts.
/// </para>
/// <para>
/// What the Certification Authorities themselves answered — Refused, or a Certificate Template not
/// loaded — is laid over the directory's view (ADR 0061), and Servability is judged on the result.
/// It therefore changes at either input's cadence: a discovery refresh, or a probe round or a
/// submission that changes what a Certification Authority is known to have answered. Both are
/// judged and audited the same way, one at a time.
/// </para>
/// <para>
/// The Enroll check is evaluated against the Enrollment Identity as the directory sees it, read
/// with the same bind as the templates (ADR 0054). When the directory could not say who that is,
/// the process token stands in, with an error in the Diagnostic Log: it is right for a gMSA or a
/// domain user, and under the Application Pool Identity it names the virtual account rather than
/// the machine account, so a grant to the machine account goes unseen until a refresh resolves it.
/// </para>
/// <para>
/// The read of Active Directory is given <see cref="ReadDeadline"/>. The LDAP library bounds its
/// requests, but no setting it offers bounds the Negotiate bind, so a domain controller that
/// accepts the connection and never answers it could hold the read, and with it the discovery
/// cycle or the start of the ACME Server, for many minutes. A read that misses the deadline is an
/// outage like any other: the view is kept and the Error line says so. The read itself cannot be
/// cancelled; it is left to finish on its own thread, and until it does no second read is made, so
/// a domain controller that hangs for hours holds one pool thread.
/// </para>
/// </remarks>
public sealed partial class DiscoveredCertificationAuthorityCatalog : ICertificationAuthorityCatalog
{
    /// <summary>
    /// The longest a refresh waits for Active Directory to be read. Far above what a healthy read
    /// takes (about a dozen round trips on the LAN), and above the LDAP library's own 30-second
    /// bounds, so that a domain controller that fails by itself is still reported with its own
    /// error; and short enough that the first read leaves the ACME Server's start well inside what
    /// IIS waits for it. Not a setting.
    /// </summary>
    public static readonly TimeSpan ReadDeadline = TimeSpan.FromSeconds(60);

    // The one target the read goes to, as the Abandoned Calls know it.
    private const string ActiveDirectory = "Active Directory";

    // What the directory is said to have answered when it gave no reason for not resolving the Enrollment Identity.
    private const string NoReasonGiven = "no reason was given";

    private readonly IActiveDirectoryReader _directory;
    private readonly IEnrollmentIdentityToken _enrollmentIdentity;
    private readonly IRequestAgentCertificateStore _requestAgentCertificates;
    private readonly IKeyAlgorithmSupport _keySupport;
    private readonly CertificationAuthorityReachabilityMonitor _answers;
    private readonly TimeProvider _clock;
    private readonly IAuditSink _audit;
    private readonly CorrelationContext _correlation;
    private readonly ILogger<DiscoveredCertificationAuthorityCatalog> _logger;
    private readonly DiscoveryConditionLog _conditions;
    private readonly ProfilePublisherLog _profilePublishers;

    // One judgement at a time: a refresh and a Certification Authority's answer arriving together
    // must not both compare against the same previous view and audit one transition twice.
    private readonly Lock _judging = new();

    // Whether a view has been judged yet: the first has no selection table before it to compare with.
    private bool _judged;

    // The Discovery View and the directory's view it was judged from are replaced together, and
    // everything read with the view is in it, so that a reader — a request, or the health check —
    // never sees a view from one refresh next to a timestamp or a store failure from another.
    private volatile State _state = new([], DiscoveryView.Empty);

    // The read abandoned at its deadline and not yet returned, if any, with when it started.
    private readonly AbandonedCalls _abandoned;

    /// <summary>Creates the catalog, empty, judging again whenever what a Certification Authority answered changes.</summary>
    public DiscoveredCertificationAuthorityCatalog(
        IActiveDirectoryReader directory,
        IEnrollmentIdentityToken enrollmentIdentity,
        IRequestAgentCertificateStore requestAgentCertificates,
        IKeyAlgorithmSupport keySupport,
        CertificationAuthorityReachabilityMonitor answers,
        TimeProvider clock,
        IAuditSink audit,
        CorrelationContext correlation,
        ILogger<DiscoveredCertificationAuthorityCatalog> logger)
    {
        ArgumentNullException.ThrowIfNull(answers);

        _directory = directory;
        _enrollmentIdentity = enrollmentIdentity;
        _requestAgentCertificates = requestAgentCertificates;
        _keySupport = keySupport;
        _answers = answers;
        _clock = clock;
        _abandoned = new AbandonedCalls(ReadDeadline, clock);
        _audit = audit;
        _correlation = correlation;
        _logger = logger;
        _conditions = new DiscoveryConditionLog(logger);
        _profilePublishers = new ProfilePublisherLog(logger);

        answers.Changed += (_, _) => Judge();
    }

    /// <inheritdoc/>
    public IReadOnlyList<CertificationAuthority> CertificationAuthorities => _state.View.CertificationAuthorities;

    /// <inheritdoc/>
    public ExtendedKeyUsageNames ExtendedKeyUsageNames => _state.View.ExtendedKeyUsageNames;

    /// <summary>The view judged when it was put in place, kept until the next judgement replaces it.</summary>
    public DiscoveryView DiscoveryView => _state.View;

    /// <inheritdoc cref="DiscoveryView.EnrollmentIdentityAccount"/>
    public string? EnrollmentIdentityAccount => _state.View.EnrollmentIdentityAccount;

    /// <inheritdoc cref="DiscoveryView.EnrollmentIdentitySid"/>
    public string? EnrollmentIdentitySid => _state.View.EnrollmentIdentitySid;

    /// <inheritdoc cref="DiscoveryView.RequestAgentStoreFailure"/>
    public string? RequestAgentStoreFailure => _state.View.RequestAgentStoreFailure;

    /// <inheritdoc cref="DiscoveryView.LastRefreshedAt"/>
    public DateTimeOffset? LastRefreshedAt => _state.View.LastRefreshedAt;

    /// <inheritdoc cref="DiscoveryView.LastAttemptedAt"/>
    public DateTimeOffset? LastAttemptedAt => _state.View.LastAttemptedAt;

    /// <summary>
    /// Reads Active Directory and replaces the view, writing an Audit Event for every Published
    /// Template that became or ceased to be Servable. An outage keeps the view and is logged, and
    /// so does a read that misses <see cref="ReadDeadline"/>.
    /// </summary>
    public async Task RefreshAsync(CancellationToken cancellationToken)
    {
        DateTimeOffset now = _clock.GetUtcNow();
        long nowTimestamp = _clock.GetTimestamp();

        lock (_judging)
        {
            _state = _state with { View = _state.View with { LastAttemptedAt = now } };
        }

        ActiveDirectorySnapshot snapshot;

        try
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            snapshot = await ReadWithinDeadlineAsync(now, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            LogOutage(exception, nowTimestamp);

            lock (_judging)
            {
                DiscoveryView current = _state.View;

                _state = _state with
                {
                    View = current with { RefreshFailure = new DiscoveryRefreshFailure(exception.Message, current.RefreshFailure?.Since ?? now) },
                };
            }

            return;
        }

        IReadOnlySet<SecurityIdentifier> token = TokenFor(snapshot);
        (IReadOnlyList<RequestAgentCertificate> requestAgentCandidates, string? requestAgentStoreFailure) = ReadRequestAgentCandidates();

        IReadOnlyList<CertificationAuthority> view = CertificationAuthorityViewBuilder.Build(
            snapshot,
            token,
            requestAgentCandidates,
            _keySupport,
            now.UtcDateTime,
            _logger,
            _conditions);

        int certificateTemplateCount =
            view.Sum(certificationAuthority => certificationAuthority.CertificateTemplates.Count);
        LogDiscovered(_logger, view.Count, certificateTemplateCount);

        ExtendedKeyUsageNames names = ApplicationPolicyNames.From(snapshot.EnterpriseOids);

        lock (_judging)
        {
            Judge(view, new DiscoveryView(_answers.Apply(view), names)
            {
                LastRefreshedAt = now,
                LastRefreshedTimestamp = nowTimestamp,
                LastAttemptedAt = now,
                EnrollmentIdentityAccount = snapshot.EnrollmentIdentity?.AccountName,
                EnrollmentIdentitySid = snapshot.EnrollmentIdentity?.ObjectSid.Value,
                EnrollmentIdentityUnresolved = snapshot.EnrollmentIdentity is null
                    ? snapshot.EnrollmentIdentityUnresolved ?? NoReasonGiven
                    : null,
                RequestAgentCandidates = requestAgentCandidates,
                RequestAgentStoreFailure = requestAgentStoreFailure,
            });
        }
    }

    /// <summary>
    /// Reads Active Directory, unless the last read is still outstanding, and waits for it no longer
    /// than <see cref="ReadDeadline"/>. A read that misses the deadline is abandoned, not cancelled
    /// (a bind in progress cannot be): it is remembered until it returns, when an Information line
    /// says how long it took, and its result is discarded. Either way, what is thrown is a
    /// <see cref="TimeoutException"/> naming the time the outstanding read started, which the
    /// caller logs as any outage.
    /// </summary>
    private Task<ActiveDirectorySnapshot> ReadWithinDeadlineAsync(DateTimeOffset startedAt, CancellationToken cancellationToken) =>
        _abandoned.CallAsync(
            ActiveDirectory,
            startedAt,
            () => _directory.ReadAsync(cancellationToken),
            NotAnsweredSince,
            (elapsed, late) => LogReadReturnedLate(_logger, elapsed, late),
            cancellationToken);

    private static string NotAnsweredSince(DateTimeOffset startedAt) =>
        string.Create(
            CultureInfo.InvariantCulture,
            $"Active Directory did not answer within {ReadDeadline.TotalSeconds} seconds; the read has been waiting since {startedAt:u}.");

    /// <summary>
    /// What a Certification Authority answered changed: the directory's view is judged again as it
    /// stands, with everything read with it kept.
    /// </summary>
    private void Judge()
    {
        lock (_judging)
        {
            IReadOnlyList<CertificationAuthority> directoryView = _state.DirectoryView;

            Judge(directoryView, _state.View.Over(_answers.Apply(directoryView)));
        }
    }

    /// <summary>
    /// Puts <paramref name="view"/>, judged from <paramref name="directoryView"/> with what the
    /// Certification Authorities answered laid over it, in place, and reports what changed against
    /// the view it replaces: the Enroll permission of a Certification Authority, each Published
    /// Template that became or ceased to be Servable, each one that arrived not Servable, and the
    /// template selection table. Called with the lock held.
    /// </summary>
    private void Judge(IReadOnlyList<CertificationAuthority> directoryView, DiscoveryView view)
    {
        DiscoveryView previous = _state.View;

        _state = new State(directoryView, view);

        LogEnrollPermissionChanges(previous.CertificationAuthorities, view.CertificationAuthorities);

        foreach (PublishedTemplateTransition transition in PublishedTemplateTransitions.Between(previous, view))
        {
            var envelope = AuditEnvelope.ForPublishedTemplate(
                _correlation.Current,
                transition.Published.CertificationAuthorityName,
                transition.Published.CertificateTemplateName,
                transition.Published.CertificateTemplateOid);

            _audit.Write(transition.Defect is ServabilityDefect defect
                ? AuditEvents.PublishedTemplateNotServableEvent(envelope, defect)
                : AuditEvents.PublishedTemplateServableEvent(envelope, transition.TemplateRevision));
        }

        // A Published Template that arrives not Servable has no transition to audit, now or later, so its
        // defect would otherwise be learned from an Order that fails. Once, when it first appears.
        foreach (PublishedTemplateDefect published in PublishedTemplateTransitions.NewlyPublishedNotServable(previous, view))
        {
            LogPublishedTemplateNotServable(
                _logger,
                published.Published.CertificationAuthorityName,
                published.Published.CertificateTemplateName,
                published.Defect);
        }

        IReadOnlyList<string> changes = _judged ? view.SelectionTable.ChangesFrom(previous.SelectionTable) : [];

        if (changes.Count > 0)
        {
            string described = string.Join("; ", changes);

            LogTemplateSelectionChanged(_logger, described);
        }

        _judged = true;

        _profilePublishers.Report(view);
    }

    /// <summary>
    /// Says once, when it changes, whether a Certification Authority lets the Enrollment Identity
    /// request certificates at all (ADR 0061): the one line an administrator finds when a
    /// CA went into maintenance mode and every Published Template it carries ceased to be Servable
    /// at once. Its Published Templates have their own Audit Events for the transition, so this is
    /// the Diagnostic Log's and happens once per change, not per refresh. A Certification Authority
    /// that arrives granting is the ordinary case and says nothing. Which of the two sources
    /// denies is said, since the remedy differs.
    /// </summary>
    private void LogEnrollPermissionChanges(IReadOnlyList<CertificationAuthority> previous, IReadOnlyList<CertificationAuthority> view)
    {
        var before = previous.ToDictionary(
            certificationAuthority => certificationAuthority.Name,
            certificationAuthority => certificationAuthority.GrantsEnroll,
            StringComparer.OrdinalIgnoreCase);

        foreach (CertificationAuthority certificationAuthority in view)
        {
            bool known = before.TryGetValue(certificationAuthority.Name, out bool granted);

            if (known ? granted == certificationAuthority.GrantsEnroll : certificationAuthority.GrantsEnroll)
            {
                continue;
            }

            if (certificationAuthority.GrantsEnroll)
            {
                LogCertificationAuthorityGrantsEnroll(_logger, certificationAuthority.Name);
            }
            else if (certificationAuthority.EnrollPermitted)
            {
                LogCertificationAuthorityRefusesEnroll(_logger, certificationAuthority.Name);
            }
            else
            {
                LogCertificationAuthorityDeniesEnroll(_logger, certificationAuthority.Name);
            }
        }
    }

    /// <summary>
    /// The SIDs the Enroll check runs against: the Enrollment Identity as the directory sees it
    /// when the directory said who that is, and the process token otherwise. The identity is
    /// logged when it is first known and whenever it changes; the fallback is logged every time,
    /// since every time it is wrong for an Application Pool Identity deployment.
    /// </summary>
    private IReadOnlySet<SecurityIdentifier> TokenFor(ActiveDirectorySnapshot snapshot)
    {
        if (snapshot.EnrollmentIdentity is not DirectoryPrincipal principal)
        {
            LogEnrollmentIdentityUnresolved(_logger, snapshot.EnrollmentIdentityUnresolved ?? NoReasonGiven);

            return _enrollmentIdentity.SecurityIdentifiers;
        }

        if (!string.Equals(principal.AccountName, _state.View.EnrollmentIdentityAccount, StringComparison.OrdinalIgnoreCase))
        {
            LogEnrollmentIdentityResolved(_logger, principal.AccountName, principal.ObjectSid, principal.TokenGroups.Count);
        }

        return DirectoryToken.Of(principal);
    }

    /// <summary>
    /// What the host holds that could sign a submission, and why the store could not be read when
    /// it could not, which goes into the view with the candidates it explains. A store that cannot
    /// be read is not an outage of the same kind as a domain controller's: only Certificate
    /// Templates that demand a signature depend on it, so the view is built without candidates and
    /// every other Certificate Template is served exactly as before.
    /// </summary>
    private (IReadOnlyList<RequestAgentCertificate> Candidates, string? Failure) ReadRequestAgentCandidates()
    {
        try
        {
            return (_requestAgentCertificates.ReadCandidates(), null);
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            LogRequestAgentStoreUnreadable(_logger, exception);

            return ([], exception.Message);
        }
    }

    private void LogOutage(Exception exception, long attemptedTimestamp)
    {
        DiscoveryView view = _state.View;

        if (view.LastRefreshedAt is DateTimeOffset lastRefreshedAt)
        {
            LogOutageServingLastView(_logger, exception, lastRefreshedAt, _clock.GetElapsedTime(view.LastRefreshedTimestamp, attemptedTimestamp));
        }
        else
        {
            LogOutageWithoutView(_logger, exception);
        }
    }

    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Discovered {CertificationAuthorityCount} Certification Authorities publishing {CertificateTemplateCount} Certificate Templates.")]
    private static partial void LogDiscovered(ILogger logger, int certificationAuthorityCount, int certificateTemplateCount);

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "Active Directory could not be read. Serving the last known good view, read at {LastRefreshedAt} ({Age} ago).")]
    private static partial void LogOutageServingLastView(
        ILogger logger,
        Exception exception,
        DateTimeOffset lastRefreshedAt,
        TimeSpan age);

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "Active Directory could not be read and no view has been read yet. No Certificate Template can be served until it is.")]
    private static partial void LogOutageWithoutView(ILogger logger, Exception exception);

    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "The read of Active Directory returned after {Elapsed}, {Late} past its deadline. Its result is discarded; " +
            "the next refresh reads afresh.")]
    private static partial void LogReadReturnedLate(ILogger logger, TimeSpan elapsed, TimeSpan late);

    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Where clients that name no profile land has changed: {Changes}. The Readiness Report and its template " +
            "selection page show the table as it stands.")]
    private static partial void LogTemplateSelectionChanged(ILogger logger, string changes);

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "Certification Authority {CertificationAuthority} publishes Certificate Template {CertificateTemplate}, " +
            "which is not served: {Defect}. The Readiness Report describes the defect and what to change.")]
    private static partial void LogPublishedTemplateNotServable(
        ILogger logger,
        string certificationAuthority,
        string certificateTemplate,
        ServabilityDefect defect);

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "The local machine's certificate store could not be read, so no Request Agent Certificate is " +
            "available. Certificate Templates that require an authorized signature are not served until it can " +
            "be read; every other Certificate Template is unaffected.")]
    private static partial void LogRequestAgentStoreUnreadable(ILogger logger, Exception exception);

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "Certification Authority {CertificationAuthority} does not let this ACME Server request certificates: " +
            "the Enroll permission (Request Certificates) on the Certification Authority itself is not granted to the " +
            "Enrollment Identity, which is how a Certification Authority is put into maintenance mode. None of the " +
            "Certificate Templates it publishes is served there until it is granted again.")]
    private static partial void LogCertificationAuthorityDeniesEnroll(ILogger logger, string certificationAuthority);

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "Certification Authority {CertificationAuthority} refused to let this ACME Server request certificates " +
            "when it was last asked, although the copy of its permissions in the directory grants the Enroll permission " +
            "(Request Certificates): the Certification Authority itself does not. None of the Certificate Templates it " +
            "publishes is served there until it answers otherwise.")]
    private static partial void LogCertificationAuthorityRefusesEnroll(ILogger logger, string certificationAuthority);

    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Certification Authority {CertificationAuthority} lets this ACME Server request certificates again.")]
    private static partial void LogCertificationAuthorityGrantsEnroll(ILogger logger, string certificationAuthority);

    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "The Enroll permission on Certificate Templates is checked as {EnrollmentIdentity} ({Sid}), as the " +
            "directory sees this ACME Server, with the {GroupCount} groups the directory expands it to.")]
    private static partial void LogEnrollmentIdentityResolved(ILogger logger, string enrollmentIdentity, SecurityIdentifier sid, int groupCount);

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "The directory could not say who this ACME Server is bound as: {Reason}. The Enroll permission on " +
            "Certificate Templates is checked against the process token instead, which under the Application Pool " +
            "Identity names the virtual account and not the machine account, so a template granting Enroll to the " +
            "machine account or to a group it belongs to is not served until a refresh resolves the identity.")]
    private static partial void LogEnrollmentIdentityUnresolved(ILogger logger, string reason);

    /// <param name="DirectoryView">The view as the directory gave it, which the answers are laid over again when they change.</param>
    /// <param name="View">
    /// What was judged from it, with the Certification Authorities' answers laid over it, and
    /// everything read with it: what is served.
    /// </param>
    private sealed record State(IReadOnlyList<CertificationAuthority> DirectoryView, DiscoveryView View);
}
