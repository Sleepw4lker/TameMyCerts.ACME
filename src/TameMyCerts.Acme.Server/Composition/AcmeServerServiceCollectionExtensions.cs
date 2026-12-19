using Microsoft.AspNetCore.Diagnostics;
using Microsoft.Extensions.Options;
using TameMyCerts.Acme.CertificationAuthority;
using TameMyCerts.Acme.CertificationAuthority.Interop;
using TameMyCerts.Acme.DirectoryServices;
using TameMyCerts.Acme.DirectoryServices.Configuration;
using TameMyCerts.Acme.DirectoryServices.Discovery;
using TameMyCerts.Acme.DirectoryServices.Ports;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Ports;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Persistence.Capacity;
using TameMyCerts.Acme.Persistence.SqlServer;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Accounts;
using TameMyCerts.Acme.Server.Administration;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.Capacity;
using TameMyCerts.Acme.Server.Health;
using TameMyCerts.Acme.Server.Hosting;
using TameMyCerts.Acme.Server.Issuance;
using TameMyCerts.Acme.Server.Logging;
using TameMyCerts.Acme.Server.Middleware;
using TameMyCerts.Acme.Server.Orders;
using TameMyCerts.Acme.Server.Protocol;
using TameMyCerts.Acme.Server.Protocol.Jws;
using TameMyCerts.Acme.Server.RateLimiting;
using TameMyCerts.Acme.Server.Renewal;
using TameMyCerts.Acme.Server.Retention;
using TameMyCerts.Acme.Server.Revocation;
using TameMyCerts.Acme.Validation;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Server.Composition;

/// <summary>The ACME Server's composition root.</summary>
public static class AcmeServerServiceCollectionExtensions
{
    /// <summary>
    /// Service key of the sink <see cref="GuardedAuditSink"/> wraps. Keyed so that the guarantee
    /// that auditing never fails an operation stays in the pipeline even when the sink behind it is
    /// substituted, which is how the test harness asserts Audit Events.
    /// </summary>
    /// <remarks>
    /// The transport is <see cref="EventLogAuditSink"/>: the Windows Event Log channel, reached
    /// through a port of our own and never the general logging abstraction (ADR 0009).
    /// </remarks>
    public const string AuditSinkTransportKey = "TameMyCerts.Acme.AuditSinkTransport";

    /// <summary>
    /// Registers everything the ACME Server is made of — options and their validation, the stores,
    /// the adapters, the background work and the hosted services — bound to the given configuration.
    /// </summary>
    public static IServiceCollection AddAcmeServer(this IServiceCollection services, IConfiguration configuration)
    {
        // Every section is validated at startup, and the ACME Server refuses to start on one that
        // fails. What happens on a later edit depends on how the section is read: the ones read once
        // are not rebuilt on a reload at all, and the ones read live pass through a gate that keeps
        // the previous values in force when the new ones fail (ADR 0059).
        services.AddSingleton<ConfigurationReloadJudge>();
        services.AddStartupOptions<AcmeServerOptions, AcmeServerOptionsValidator>(configuration, AcmeServerOptions.SectionName);
        services.AddReloadableOptions<DiscoveryOptions, DiscoveryOptionsValidator>(configuration, DiscoveryOptions.SectionName);
        services.AddStartupOptions<BackgroundCycleOptions, BackgroundCycleOptionsValidator>(configuration, BackgroundCycleOptions.SectionName);
        services.AddReloadableOptions<ValidationOptions, ValidationOptionsValidator>(configuration, ValidationOptions.SectionName);
        services.AddReloadableOptions<RateLimitingOptions, RateLimitingOptionsValidator>(configuration, RateLimitingOptions.SectionName);
        services.AddReloadableOptions<HealthOptions, HealthOptionsValidator>(configuration, HealthOptions.SectionName);
        services.AddReloadableOptions<TrustedProxyOptions, TrustedProxyOptionsValidator>(configuration, TrustedProxyOptions.SectionName, TrustedProxyOptions.Setting);
        services.AddReloadableOptions<RevocationOptions>(configuration, RevocationOptions.SectionName);
        services.AddReloadableOptions<RetentionOptions, RetentionOptionsValidator>(configuration, RetentionOptions.SectionName);
        services.AddReloadableOptions<IssuanceOptions>(configuration, IssuanceOptions.SectionName);
        services.AddReloadableOptions<AdminEventOptions, AdminEventOptionsValidator>(configuration, AdminEventOptions.SectionName);

        services.AddSingleton(TimeProvider.System);

        // The protocol surface: nonces and Accounts behind narrow stores (ADR 0006), and the JWS
        // reader every POST goes through.
        services.AddScoped<NonceStore>();
        services.AddScoped<AccountStore>();
        services.AddScoped<IAccountKeyHistory, AccountKeyHistoryStore>();
        services.AddScoped<JwsRequestReader>();
        services.AddScoped<AccountRegistration>();
        services.AddScoped<AccountKeyRollover>();
        services.AddScoped<AccountDeactivation>();

        // Orders: the state machine's stores, and placement, Authorization deactivation and
        // Challenge attempts above them.
        services.AddScoped<OrderStore>();
        services.AddScoped<AuthorizationStore>();
        services.AddScoped<ChallengeStore>();
        services.AddScoped<NamedProfile>();
        services.AddScoped<OrderAdmission>();
        services.AddScoped<OrderPlacement>();
        services.AddScoped<AuthorizationDeactivation>();
        services.AddScoped<ChallengeAttempt>();

        // Issuance: finalization submits inline, since a Pending Request is never expected and a
        // round trip is seconds (ADR 0011); the sweep fails what a crash left processing (ADR 0061).
        services.AddScoped<IssuanceRecordStore>();
        services.AddScoped<ChainCertificateStore>();
        services.AddScoped<ServedCertificateTemplateStore>();
        services.AddScoped<FinalizationOutcomeRecorder>();
        services.AddScoped<SubmissionDescription>();
        services.AddScoped<RequestAgentSignature>();
        services.AddScoped<OrderFinalization>();

        // The schema is checked as the ACME Server starts, and again every background cycle, first
        // of the units, for as long as the database has not answered (ADR 0029).
        services.AddSingleton<DatabaseSchemaCheck>();
        services.AddSingleton<IBackgroundWorkUnit, DatabaseSchemaWorkUnit>();
        services.AddScoped<IBackgroundWorkUnit, OrphanedSubmissionWorkUnit>();

        // The stored chain is a cache over the CA (ADR 0022): the sweep discards it after the
        // configured period (Acme:Retention:CertificateChainCache), retrieval fetches it back, and the limiter on that path is held here
        // because the middleware cannot see whether the cache is there.
        services.AddScoped<IBackgroundWorkUnit, CertificateCacheExpiryWorkUnit>();
        services.AddScoped<CertificateRetrieval>();
        services.AddSingleton<CertificateRetrievalRateLimiter>();

        // Retention derived from purpose (ADR 0021): the sweep runs here because the Express
        // edition has no agent to schedule it with, one batched delete per table per cycle. The
        // database is then measured against its limit, which the two creating endpoints ask.
        services.AddScoped<IBackgroundWorkUnit, RetentionSweepWorkUnit>();
        services.AddReloadableOptions<DatabaseCapacityOptions, DatabaseCapacityOptionsValidator>(
            configuration, DatabaseCapacityOptions.SectionName);
        services.AddScoped<IDatabaseSizeProbe, SqlServerDatabaseSizeProbe>();
        services.AddSingleton<DatabaseCapacityMonitor>();
        services.AddScoped<IBackgroundWorkUnit, DatabaseCapacityWorkUnit>();
        services.AddSingleton<IBackgroundWorkUnit, DiagnosticLogSweepWorkUnit>();

        // Revocation: at the CA under officer rights, for our own Issuance Records only (ADR 0004).
        services.AddScoped<CertificateRevocation>();

        // Renewal information: the Renewal Window from the Issuance Record and the live template (ADR 0012).
        services.AddScoped<RenewalInformation>();

        // The Certification Authority, over COM through hand-written declarations (ADR
        // 0018). The translation is covered against a fake of the seam; the seam itself is the
        // adapter. Both are one for the process: neither holds a connection between operations.
        services.AddSingleton<ICertificationAuthorityInterop, ComCertificationAuthorityInterop>();
        services.AddSingleton<ICertificationAuthorityClient, CertificationAuthorityClient>();

        // At most four submissions, retrievals and revocations in flight to one Certification
        // Authority; the rest wait without a thread, for a bounded time (ADR 0061). The probes
        // do not take part.
        services.AddSingleton<CertificationAuthorityCallLimit>();

        // The Certification Authorities' Admin Events (ADR 0009): a call hung past five minutes,
        // measured again every background cycle so that it clears in time, and denials across many
        // Accounts and answers a Servable template should never produce, whose windows the condition
        // trackers end.
        services.AddSingleton<CertificationAuthorityHangMonitor>();
        services.AddSingleton<CertificationAuthorityDenialMonitor>();
        services.AddSingleton<CertificationAuthorityAnswerMonitor>();
        services.AddSingleton<IBackgroundWorkUnit, CertificationAuthorityAdminEventWorkUnit>();

        // A revocation or a download goes to where the issuing Certification Authority is now,
        // found by its name, so that one moved to another host keeps serving its older
        // certificates (ADR 0022).
        services.AddSingleton<IssuingCertificationAuthorityAddress>();

        // Which Certification Authority a submission goes to is decided at finalization among those
        // publishing the chosen Certificate Template (ADR 0061), and what this host can verify
        // decides which templates are Servable here at all.
        services.AddSingleton<CertificationAuthorityChoice>();
        services.AddSingleton<IKeyAlgorithmSupport, PlatformKeyAlgorithmSupport>();

        // The host's own certificate store, for the Request Agent Signature a Certificate Template
        // can demand (ADR 0042). Read on every discovery refresh and used on submission; it holds
        // nothing between calls, so one for the process.
        services.AddSingleton<IRequestAgentCertificateStore, WindowsRequestAgentCertificateStore>();
        services.AddSingleton<RequestAgentSigningConditions>();

        // ADR 0008: Challenge validators are registered here, at compile time. Adding a type is
        // one implementation and one line. The offer an Authorization makes is derived from them,
        // narrowed to what the deployment offers (ADR 0053).
        services.AddChallengeValidator<Http01ChallengeValidator>(Http01ChallengeValidator.ChallengeType);
        services.AddChallengeValidator<Dns01ChallengeValidator>(Dns01ChallengeValidator.ChallengeType);
        services.AddChallengeValidator<DnsPersist01ChallengeValidator>(DnsPersist01ChallengeValidator.ChallengeType);
        services.AddChallengeValidator<TlsAlpn01ChallengeValidator>(TlsAlpn01ChallengeValidator.ChallengeType);
        services.AddSingleton<OfferedChallengeTypes>();
        services.AddSingleton<DnsPersistIssuers>();
        services.AddScoped<ChallengeOffering>();
        // #1255: every http-01 request names the product and the major and minor of the version
        // the service reports elsewhere, so a server owner can let it through a WAF and find it in
        // the logs.
        services.AddHttpClient<IOutboundHttpProbe, OutboundHttpProbe>(
                client => OutboundHttpPolicy.Configure(client, ServiceLifecycleAuditor.AssemblyVersion))
            .ConfigurePrimaryHttpMessageHandler(OutboundHttpPolicy.CreateHandler);
        services.AddSingleton<ITlsAlpnProbe, TlsAlpnProbe>();

        // ADR 0044: a Validation Target is resolved above the port and judged there, so that the
        // address a probe dials is one ValidationTargetPolicy has already permitted. ADR 0045 adds
        // the deployment's own ranges to that judgement; one policy for the process, because it
        // holds no state beyond the settings it reads and the ranges it parsed from them.
        services.AddSingleton<ValidationTargetPolicy>();

        // ADR 0044, ADR 0070: the host's own addresses, read once for the process. Readiness (who is
        // "on this host") and Validation (which targets lead back to it) share the instance.
        services.AddSingleton<IHostAddressSource, PlatformHostAddressSource>();
        services.AddSingleton<OwnHostAddresses>();

        // Which signs of a Trusted Proxy misconfiguration the Readiness Report shows (ADR 0070).
        services.AddSingleton<TrustedProxyMonitor>();

        services.AddSingleton<IAddressResolver, PlatformAddressResolver>();

        // ADR 0007: dns-01 reads the record from the zone's authoritative servers. The client is
        // one for the process, onto the resolvers this host is configured with.
        services.AddSingleton(DnsQueryPolicy.CreateLookupClient());
        services.AddSingleton<IDnsResolver, DnsClientResolver>();

        // ADR 0009: a check at startup, on every reload of the Validation settings and hourly from the
        // background cycle (every five minutes while it cannot resolve) judges the name servers of the
        // host's domain (IHostDomainName, below) against the Query Targets.
        services.AddSingleton<DomainNameServerCheck>();
        services.AddSingleton<IBackgroundWorkUnit, DomainNameServerCheckWorkUnit>();

        // ADR 0005: Validation runs in a loop of its own, from the queue the database is: a pool of
        // workers shared out among the Accounts in turns. One for the process, because the turns
        // and the workers are the node's; each attempt works through stores of its own scope.
        services.AddSingleton<ValidationPool>();
        services.AddSingleton<ValidationEngineMonitor>();

        // ADR 0009: every attempt is counted by the egress aggregator, one per node like the flood
        // control its Admin Events go through, so that its window holds this node's attempts.
        services.AddSingleton<ValidationEgressMonitor>();

        // The background cycle measures its window too, so that a condition whose attempts stopped
        // altogether clears once a full window holds none of them.
        services.AddSingleton<IBackgroundWorkUnit, ValidationEgressWorkUnit>();

        // ADR 0025, ADR 0049: the in-box limiters, scoped per node, each asked inside its handler,
        // because the Account a limit is counted against, or the outcome it counts, is known only
        // there: newAccount counts Accounts created, not requests. Singletons, so that a window
        // outlives the request that opened it. The nonce limit is one of them since a badNonce
        // refusal spends from it too, and only the JWS reader knows of one (ADR 0065).
        services.AddSingleton<NewAccountRateLimiter>();
        services.AddSingleton<NonceRateLimiter>();
        services.AddSingleton<NewOrderRateLimiter>();
        services.AddSingleton<NewOrderIdentifierRateLimiter>();
        services.AddSingleton<ChallengeAttemptRateLimiter>();

        // The Validation engine counts the failures this limit refuses on, through a port, since
        // it sits below the ACME Server; both reach the one window per Account and Identifier.
        services.AddSingleton<FailedValidationRateLimiter>();
        services.AddSingleton<IFailedValidationCounter>(provider => provider.GetRequiredService<FailedValidationRateLimiter>());
        services.AddSingleton<KeyChangeRateLimiter>();
        services.AddSingleton<VerificationFailureRateLimiter>();
        services.AddSingleton<RevocationRefusalRateLimiter>();

        // Discovery: the directory is read into one last-known-good view, and the profile catalog
        // above it decides which Certificate Templates are offered (ADR 0050). Everything
        // discovered is served; the Enroll permission on the template and on the Certification
        // Authority is the control (ADR 0061).
        services.AddSingleton<IActiveDirectoryReader, LdapActiveDirectoryReader>();
        services.AddSingleton<IEnrollmentIdentityToken, WindowsEnrollmentIdentityToken>();
        services.AddSingleton<DiscoveredCertificationAuthorityCatalog>();
        services.AddSingleton<ICertificationAuthorityCatalog>(provider =>
            provider.GetRequiredService<DiscoveredCertificationAuthorityCatalog>());
        services.AddSingleton<IDiscoverySchedule, DiscoverySchedule>();
        // A Request Agent Certificate that could not sign brings the next refresh forward (ADR 0042).
        services.AddSingleton<DiscoveryRefreshRequest>();
        services.AddSingleton<IDiscoveryWorkUnit, DiscoveryRefreshWorkUnit>();
        services.AddSingleton<ProfileCatalog>();
        services.AddSingleton<AcmeUrls>();
        services.AddSingleton<IServerUrls>(provider => provider.GetRequiredService<AcmeUrls>());

        // Auditing (ADR 0009, ADR 0023): one correlation identifier per request or work item, the
        // health of both sinks, and the Event Log channel behind the guard that keeps a failed
        // write from failing the operation it describes.
        services.AddSingleton<CorrelationContext>();
        services.AddSingleton<LoggingHealth>();
        services.AddSingleton<IAuditEventTransport, EtwAuditEventTransport>();
        services.AddKeyedSingleton<IAuditSink, EventLogAuditSink>(AuditSinkTransportKey);
        services.AddSingleton<IAuditSink>(provider => new GuardedAuditSink(
            provider.GetRequiredKeyedService<IAuditSink>(AuditSinkTransportKey),
            provider.GetRequiredService<LoggingHealth>(),
            provider.GetRequiredService<ILogger<GuardedAuditSink>>()));
        services.AddSingleton<IAuditChannelRegistration, EventLogAuditChannelRegistration>();

        // Admin Events (ADR 0009): the provider's Admin channel, behind the flood control that
        // decides what is due, holds the hourly cap and keeps a failed write from failing anything.
        // A background unit writes the cap's summary when its window ends.
        services.AddSingleton<IAdminEventSink, EventLogAdminEventSink>();
        services.AddSingleton<AdminEventFloodControl>();

        // Above the flood control, the conditions themselves: one tracker per raising and clearing
        // event pair, each keeping its conditions' Since, counts and the time that ends them.
        services.AddSingleton<AdminConditionTrackers>();
        services.AddSingleton<UnhandledExceptionReporter>();

        // A busy database is the persistence layer's to recognise and the monitor's to count:
        // requests, Validation attempts and background work all report to it (ADR 0119).
        services.AddSingleton(provider => new DatabaseBusyMonitor(
            provider.GetRequiredService<AdminConditionTrackers>(),
            provider.GetRequiredService<CorrelationContext>(),
            DatabaseFailure.BusyReason));
        services.AddSingleton<ManualCertificateActions>();
        services.AddSingleton<StartupRefusal>();

        // The conditions are measured last in the cycle, from what the units before them recorded,
        // and the database's own measurement among them, so that a work unit failing for want of
        // the database is reported as the database being unreachable alone.
        services.AddSingleton<IBackgroundWorkUnit, DiscoveryConditionsWorkUnit>();
        services.AddSingleton<IssuedKeysMonitor>();
        services.AddScoped<IBackgroundWorkUnit, IssuedKeysWorkUnit>();
        services.AddSingleton<IBackgroundWorkUnit, ServiceConditionsWorkUnit>();
        services.AddSingleton<IBackgroundWorkUnit, ManualCertificateActionsWorkUnit>();

        // Certificate continuity (ADR 0009): a client that keeps failing for the same name or
        // template, counted in memory and aged out by its condition tracker, and the certificates not
        // renewed, evaluated once a day.
        // The threshold is read live, at every failure, so a reload applies from the next one (ADR 0125).
        services.AddSingleton(provider =>
        {
            IOptionsMonitor<AdminEventOptions> options = provider.GetRequiredService<IOptionsMonitor<AdminEventOptions>>();

            return new ClientFailureMonitor(provider.GetRequiredService<AdminConditionTrackers>(), () => options.CurrentValue.ClientFailuresInARow);
        });
        services.AddSingleton<RenewalContinuitySchedule>();
        services.AddScoped<IBackgroundWorkUnit, RenewalContinuityWorkUnit>();

        // No answer carries an exception's text or stack frames, in any environment: in Development
        // the framework's exception page would render a failure raised above the failure handler,
        // and this filter answers it the way the failure handler does instead (ADR 0114).
        services.AddSingleton<IDeveloperPageExceptionFilter, NoDeveloperExceptionPage>();

        // Nor does the hosting layer's startup error page: a request pipeline that cannot be built
        // fails the start instead (ADR 0114). The guard goes first among the startup filters, the
        // hosting defaults' own included, so that it wraps all of them.
        services.AddSingleton<PipelineBuildGuard>();
        services.Insert(0, ServiceDescriptor.Singleton<IStartupFilter>(provider => provider.GetRequiredService<PipelineBuildGuard>()));
        services.AddSingleton<IHostedService>(provider => provider.GetRequiredService<PipelineBuildGuard>());

        // Health (ADR 0028): the readiness report is assembled from what the cycles have already
        // measured.
        services.AddSingleton<CertificationAuthorityReachabilityMonitor>();
        services.AddSingleton<IDiscoveryWorkUnit, CertificationAuthorityReachabilityWorkUnit>();
        services.AddSingleton<ReadinessReport>();

        // What the cycles measure for the Admin channel besides (ADR 0009): each in the background
        // cycle, at the interval ADR 0009 records, so that a stalled discovery cycle or Validation engine
        // is still watched by a loop that is not stalled. The Validation queue is measured once more at
        // the start, before the engine takes anything from it.
        services.AddSingleton<ValidationEngineCheck>();
        services.AddSingleton<IBackgroundWorkUnit, ValidationEngineWorkUnit>();
        services.AddSingleton<IBackgroundWorkUnit, DiscoveryCycleWatchdogWorkUnit>();
        services.AddSingleton<IBackgroundWorkUnit, RequestAgentCertificateWorkUnit>();
        services.AddSingleton<IBackgroundWorkUnit, AuditChannelWrapWorkUnit>();
        services.AddSingleton<IHttpsCertificateReader, LoopbackHttpsCertificateReader>();
        services.AddSingleton<IBackgroundWorkUnit, HttpsCertificateWorkUnit>();
        services.AddSingleton<IHostDomainName, PlatformHostDomainName>();
        services.AddSingleton<IBackgroundWorkUnit, ResolverSelfProbeWorkUnit>();

        // ADR 0015: whether this host can revoke, checked at the start, on every reload of the
        // revocation settings, and from the background cycle while the library has not loaded.
        services.AddSingleton<AdministrationLibraryCheck>();
        services.AddSingleton<IBackgroundWorkUnit, AdministrationLibraryCheckWorkUnit>();

        // Every condition tracker applies its policy immediately before the flush, so that a condition
        // time has ended is cleared before the flush would repeat it (ADR 0009).
        services.AddSingleton<IBackgroundWorkUnit, AdminConditionTickWorkUnit>();

        // The flood control's flush is the cycle's last unit: every measurement before it has raised
        // what it found, so that a condition still measured is repeated by its own raise, with what
        // was measured now, and the flush repeats only those nobody raised again (ADR 0009).
        services.AddSingleton<IBackgroundWorkUnit, AdminEventSuppressionWorkUnit>();

        // Two cycles, each never overlapping itself, beside the Validation engine's loop (ADR 0005):
        // the background cycle for housekeeping, the discovery cycle for what waits on a directory
        // or a Certification Authority. Both record how each unit fared, for readiness (ADR 0028).
        services.AddSingleton<WorkUnitHealth>();
        services.AddSingleton<IBackgroundCycle, BackgroundCycle>();
        services.AddSingleton<IDiscoveryCycle, DiscoveryCycle>();

        // A Challenge answer has this node's Validation engine look at its queue at once instead of
        // at the next tick (ADR 0005); the endpoint signals, the engine listens. Neither cycle has a
        // wake.
        services.AddSingleton<ValidationWake>();
        services.AddSingleton(provider => new BackgroundCycleScheduler(provider.GetRequiredService<TimeProvider>(), Random.Shared));
        services.AddSingleton<DiscoveryCycleScheduler>();

        // The database maintenance units run on one node of a farm at a time, under an application
        // lock in the database the nodes share (ADR 0005).
        services.AddScoped<IWorkUnitLock, SqlServerWorkUnitLock>();

        services.AddAcmeDatabase(provider =>
            provider.GetRequiredService<IOptions<AcmeServerOptions>>().Value.ConnectionString);

        // A host whose database carries a schema these binaries were not built for does not start
        // (ADR 0029). Whether this host can revoke is checked next, and a host that cannot starts
        // degraded (ADR 0015). The audit channel and the Diagnostic Log's directory are checked
        // before anything is written to either, and neither failing keeps the ACME Server down. Discovery runs before the first
        // request; the cycle keeps it fresh afterwards. The lifecycle auditor goes last, so that
        // the start event is written once everything before it has started.
        services.AddHostedService<DatabaseSchemaStartupHostedService>();
        services.AddHostedService<AdministrationLibraryCheckHostedService>();
        services.AddHostedService<AuditChannelStartupCheck>();
        services.AddHostedService<DiagnosticLogStartupCheck>();
        services.AddHostedService<DiscoveryStartupHostedService>();
        services.AddHostedService<ValidationEngineStartupCheck>();
        services.AddHostedService<BackgroundCycleHostedService>();
        services.AddHostedService<ValidationHostedService>();
        services.AddHostedService<DiscoveryCycleHostedService>();
        services.AddHostedService<DomainNameServerCheckHostedService>();
        services.AddHostedService<ConfigurationReload>();
        services.AddHostedService<ServiceLifecycleAuditor>();

        // The host validates every section before any of the above starts, and a section refused
        // there refuses the start: the validation is wrapped so that the refusal is an Admin Event.
        // Stryker disable once Linq: the options register exactly one startup validator, so First and Last find the same descriptor
        ServiceDescriptor validation = services.Last(descriptor => descriptor.ServiceType == typeof(IStartupValidator));
        services.Remove(validation);
        services.AddTransient<IStartupValidator>(provider => new StartupRefusalReportingValidator(
            (IStartupValidator)ActivatorUtilities.CreateInstance(provider, validation.ImplementationType!),
            provider.GetRequiredService<StartupRefusal>()));

        return services;
    }

    /// <summary>
    /// Registers one Challenge validator, and records its type among those the build implements,
    /// so that the settings check and the Challenge Offer know the type without constructing the
    /// validator (ADR 0053). The name is given beside the type because the validators are scoped
    /// and need their ports; a test holds the two lists to each other.
    /// </summary>
    private static void AddChallengeValidator<TValidator>(this IServiceCollection services, string challengeType)
        where TValidator : class, IChallengeValidator
    {
        services.AddScoped<IChallengeValidator, TValidator>();
        services.AddSingleton(new ImplementedChallengeType(challengeType));
    }

    /// <summary>
    /// Options read once, at startup: bound from the section and validated before the host starts,
    /// and never rebuilt on a reload, since nothing reads them again. Without a change-token source
    /// a later edit of the section does nothing until the next recycle, which validates it afresh.
    /// </summary>
    private static void AddStartupOptions<TOptions, TValidator>(this IServiceCollection services, IConfiguration configuration, string sectionName)
        where TOptions : class, new()
        where TValidator : class, IValidateOptions<TOptions>
    {
        services.AddStartupOptions<TOptions>(configuration, sectionName);
        services.AddSingleton<IValidateOptions<TOptions>, TValidator>();
    }

    private static void AddStartupOptions<TOptions>(this IServiceCollection services, IConfiguration configuration, string sectionName)
        where TOptions : class, new()
    {
        IConfigurationSection section = configuration.GetSection(sectionName);

        services.AddOptions<TOptions>()
            .Configure(options => section.Bind(options))
            .ValidateOnStart();

        // A list written as a plain string is refused rather than skipped by the binder (ADR 0118),
        // at the start and, for options read live, by the reload gate, which runs every validator.
        services.AddSingleton<IValidateOptions<TOptions>>(new ListSettingFormValidator<TOptions>(section));

        // The start validates through the monitor, whose reading, with no change-token source, is
        // the one for the life of the process. IOptions<T> is handed that same reading, rather than
        // the framework's own first-read snapshot, which a consumer resolved late — after an edit —
        // would otherwise bind and validate from the file as it stands then.
        services.AddSingleton<IOptions<TOptions>>(provider =>
            new OptionsWrapper<TOptions>(provider.GetRequiredService<IOptionsMonitor<TOptions>>().CurrentValue));
    }

    /// <summary>
    /// Options read live: bound and validated as the startup ones, and rebuilt on a reload only
    /// when the section still passes the same validator, through the gate that is the options
    /// monitor's change-token source (ADR 0059). A section that fails leaves the previous values
    /// in force and is reported by the <see cref="ConfigurationReloadJudge"/>, under the section's
    /// path, or under <c>reportedAs</c> when the options are one setting of a larger section.
    /// </summary>
    private static void AddReloadableOptions<TOptions, TValidator>(this IServiceCollection services, IConfiguration configuration, string sectionName, string? reportedAs = null)
        where TOptions : class, new()
        where TValidator : class, IValidateOptions<TOptions>
    {
        services.AddReloadableOptions<TOptions>(configuration, sectionName, reportedAs);
        services.AddSingleton<IValidateOptions<TOptions>, TValidator>();
    }

    /// <summary>
    /// Options read live whose section has no rule of its own, a switch say: the reload gate still
    /// stands in front of them, so that a value the binder cannot read, or a list written in the
    /// wrong form, keeps the previous values in force rather than reaching the options monitor.
    /// </summary>
    private static void AddReloadableOptions<TOptions>(this IServiceCollection services, IConfiguration configuration, string sectionName, string? reportedAs = null)
        where TOptions : class, new()
    {
        IConfigurationSection section = configuration.GetSection(sectionName);

        services.AddStartupOptions<TOptions>(configuration, sectionName);
        services.AddSingleton(provider => new ConfigurationReloadGate<TOptions>(
            section,
            provider.GetServices<IValidateOptions<TOptions>>(),
            provider.GetRequiredService<ConfigurationReloadJudge>(),
            reportedAs));

        // The same gate twice: the options monitor's change-token source, and one of the gates the
        // configuration reload has judge each reload, in the order they are registered here.
        services.AddSingleton<IOptionsChangeTokenSource<TOptions>>(provider => provider.GetRequiredService<ConfigurationReloadGate<TOptions>>());
        services.AddSingleton<IConfigurationReloadGate>(provider => provider.GetRequiredService<ConfigurationReloadGate<TOptions>>());
    }
}
