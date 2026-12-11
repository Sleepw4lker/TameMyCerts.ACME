using System.Net;
using System.Reflection;
using System.Security.Authentication;
using System.Security.Claims;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Configuration.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.CertificationAuthority.Interop;
using TameMyCerts.Acme.DirectoryServices.Ports;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Domain.Ports;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Persistence.Capacity;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.Composition;
using TameMyCerts.Acme.Server.Health;
using TameMyCerts.Acme.Server.Hosting;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Tests;
using TameMyCerts.Acme.Validation;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Server.Tests.Harness;

/// <summary>
/// Hosts the real ACME Server in memory and drives it over HTTP.
/// </summary>
/// <remarks>
/// <para>
/// There is one seam. Everything above the adapter layer runs for real — routing, problem
/// documents, serialisation, discovery and the persistence model — and only the ports out of the
/// process are faked: the Certification Authority, Active Directory and the Enrollment Identity's
/// token, DNS, outbound HTTP, the audit sink and the audit channel's registration, and the clock.
/// A test shapes the directory through <see cref="WithCertificationAuthority"/> before the host
/// starts, and through <see cref="ActiveDirectory"/> once it has, to stand in for an
/// administrator's change.
/// </para>
/// <para>
/// The Diagnostic Log's file sink is replaced by <see cref="Log"/>, which captures what the ACME
/// Server would have written. Audit Events are asserted; Diagnostic Log content is not, with two
/// exceptions: that no secret ever reaches it, and the protocol trace, whose lines are a feature
/// with a documented shape rather than narrative.
/// </para>
/// <para>
/// Nothing here waits. The background cycle's schedule is off and tests invoke
/// <see cref="RunBackgroundCycleAsync"/> when they want one to happen.
/// </para>
/// </remarks>
public sealed class AcmeServerHarness : WebApplicationFactory<Program>
{
    public const string BaseUrl = "https://acme.example.test";

    /// <summary>The server's content root: its project directory in the working tree the tests run in.</summary>
    public static string ServerContentRoot { get; } = Path.Combine(WorkingTree.Root, "src", "TameMyCerts.Acme.Server");

    /// <summary>
    /// The Diagnostic Log folder of this test process. Processes of the same account (concurrent CI jobs, the
    /// parallel coverage run) must not contend for one folder, so it carries a unique name and goes when the process ends.
    /// </summary>
    private static readonly string s_diagnosticLogDirectory = CreateDiagnosticLogDirectory();

    /// <summary>A connection string the tests never connect with: the test database goes in below.</summary>
    private const string UnusedSqlServerConnectionString =
        "Server=(local);Database=TameMyCertsAcme;Integrated Security=true;Encrypt=true";

    private readonly Dictionary<string, string?> _settings;
    private SettingsFileOnDisk? _settingsFile;
    private readonly TestDatabaseConnection _database = TestDatabaseConnection.Open();
    private readonly HashSet<Type> _withoutValidators = [];
    private readonly List<ServiceDescriptor> _workUnits = [];
    private readonly List<IInterceptor> _databaseInterceptors = [];
    private string[]? _appliedMigrations;
    private bool _databaseUnreachable;
    private bool _databaseDownAtStart;
    private bool _databaseMeasuredByTheEngine;
    private bool _connectionPerContext;
    private TimeProvider? _clock;

    public AcmeServerHarness()
    {
        _settings = new Dictionary<string, string?>
        {
            ["Acme:BaseUrl"] = BaseUrl,
            ["Acme:ConnectionString"] = UnusedSqlServerConnectionString,
            ["Acme:DiagnosticLog:Directory"] = s_diagnosticLogDirectory,
            ["Logging:LogLevel:Default"] = "Warning",

            // Revocation ships off (ADR 0004); nearly every test about it needs it on, and a test about it
            // being off says so.
            ["Acme:Revocation:Enabled"] = "true",

            // The fast suite's one SQLite connection holds one transaction at a time, so attempts that
            // overlap would trip over each other there; on SQL Server, where each context has a
            // connection of its own, the shipped default applies.
            ["Acme:Validation:MaximumConcurrentAttempts"] = TestDatabaseConnection.SqlServer is null ? "1" : "10",
        };
    }

    public FakeActiveDirectory ActiveDirectory { get; } = new();

    public FakeAuditSink AuditSink { get; } = new();

    /// <summary>The Admin channel, behind the flood control a deployment runs.</summary>
    public FakeAdminEventSink AdminEventSink { get; } = new();

    /// <summary>Whether the audit channel is registered on this host. It is, unless a test says the installer was skipped.</summary>
    public FakeAuditChannelRegistration AuditChannelRegistration { get; } = new();

    public FakeCertificationAuthorityClient CertificationAuthorityClient { get; } = new();

    /// <summary>How big the database says it is. The engine's catalog is a port; the limit it is measured against is configuration.</summary>
    public FakeDatabaseSizeProbe DatabaseSize { get; } = new();

    public FakeDnsResolver DnsResolver { get; } = new();

    /// <summary>The application lock the farm's nodes share: no other node holds it, unless a test says one does.</summary>
    public FakeWorkUnitLock WorkUnitLock { get; } = new();

    /// <summary>The DNS domain the host is a member of, which the resolver self-probe asks about and whose name servers are checked against the Query Targets: none unless a test says so.</summary>
    public FakeHostDomainName HostDomain { get; } = new();

    /// <summary>The certificate the host's HTTPS binding presents.</summary>
    public FakeHttpsCertificateReader HttpsBinding { get; } = new();

    /// <summary>
    /// The outage <see cref="WithDatabaseDownAtStart"/> begins; a test clears
    /// <see cref="DatabaseOutage.IsDown"/> to bring the database back.
    /// </summary>
    public DatabaseOutage DatabaseOutage { get; } = new();

    /// <summary>What reached the Diagnostic Log, in place of the file sink.</summary>
    public LogCapture Log { get; } = new();

    public FakeOutboundHttpProbe OutboundHttpProbe { get; } = new();

    public FakeTlsAlpnProbe TlsAlpnProbe { get; } = new();

    /// <summary>Where a name resolves to, for the Validation target policy to judge.</summary>
    public FakeAddressResolver AddressResolver { get; } = new();

    /// <summary>The addresses the ACME Server's own host carries, which are none unless a test says so.</summary>
    public FakeHostAddressSource HostAddresses { get; } = new();

    /// <summary>The host's certificate store, as a test stocks it with Request Agent Certificates.</summary>
    public FakeRequestAgentCertificateStore RequestAgentCertificates { get; } = new();

    /// <summary>What this host's cryptography can verify: everything, unless a test takes ML-DSA away to stand in for an older host.</summary>
    public FakeKeyAlgorithmSupport KeySupport { get; } = new();

    public FakeTimeProvider Clock { get; } = new(new DateTimeOffset(2026, 3, 1, 12, 0, 0, TimeSpan.Zero));

    /// <summary>The address requests appear to come from. Rate limits are per address.</summary>
    public IPAddress? RemoteIpAddress { get; set; } = IPAddress.Parse("203.0.113.10");

    /// <summary>
    /// The <c>X-Forwarded-For</c> every request carries, one header line per entry, as a reverse
    /// proxy in front would set it; null, the default, for requests that carry none.
    /// </summary>
    public string[]? ForwardedFor { get; set; }

    /// <summary>
    /// The scheme requests appear to arrive with. The test server has no TLS, so the harness says
    /// <c>https</c>, which is what every request to a real ACME Server arrives with (ADR 0075); a
    /// test of the refusal sets <c>http</c>.
    /// </summary>
    public string RequestScheme { get; set; } = Uri.UriSchemeHttps;

    /// <summary>
    /// The TLS protocol the connection of a request appears to have negotiated, or null, the
    /// default, for a request with no TLS handshake to report, which the test server never has. The
    /// ACME Server serves a request whose protocol is not reported (ADR 0075).
    /// </summary>
    public SslProtocols? TlsProtocol { get; set; }

    /// <summary>
    /// Who the site has authenticated the caller as, or null for an anonymous one, which is what
    /// every ACME request is. Only there to show that an identity a site puts on a request grants
    /// nothing: the readiness endpoint judges the caller by address alone.
    /// </summary>
    public ClaimsPrincipal? AuthenticatedCaller { get; set; }

    /// <summary>
    /// Whether requests reach the application with no raw request target, as from a host that
    /// gives none. Off by default: Kestrel, IIS and HTTP.sys give one.
    /// </summary>
    public bool WithholdsRequestTarget { get; set; }

    /// <summary>
    /// What reading the body of a POST throws, after its first byte, as the server's body does when
    /// the client drops the connection or cuts the body off; null, the default, for a body that reads.
    /// </summary>
    public Exception? PostBodyFailure { get; set; }

    /// <summary>
    /// Whether every POST arrives with its <c>RequestAborted</c> already fired, as one whose client
    /// has gone away does. Off by default.
    /// </summary>
    public bool PostsAborted { get; set; }

    /// <summary>
    /// Makes the database report exactly these migrations as applied, whatever its tables are: a
    /// deployment whose upgrade was never run, or one whose database a later version made. Nothing
    /// says this and the schema is what the installer left.
    /// </summary>
    public AcmeServerHarness WithSchemaRecordedAs(params string[] migrations)
    {
        _appliedMigrations = migrations;

        return this;
    }

    /// <summary>
    /// Stands the ACME Server up on a database it cannot reach at all, the way a SQL Server that is
    /// down looks from here: nothing about the schema can be learned, and the ACME Server has to
    /// start regardless, because an outage is not a deployment error (ADR 0028).
    /// </summary>
    public AcmeServerHarness WithUnreachableDatabase()
    {
        _databaseUnreachable = true;

        return this;
    }

    /// <summary>
    /// Takes the database down once the installer's part is done, before the ACME Server's own
    /// startup checks reach it, the way a host that boots before its SQL Server accepts
    /// connections looks from here: the schema is there, and nothing can be learned about it
    /// until the test brings the database back through <see cref="DatabaseOutage"/>.
    /// </summary>
    public AcmeServerHarness WithDatabaseDownAtStart()
    {
        _databaseDownAtStart = true;

        return this;
    }

    /// <summary>
    /// Leaves the database measured by the engine itself, from its catalog, instead of by
    /// <see cref="DatabaseSize"/>: for a test of what the used space really does. SQL Server only,
    /// since SQLite has no such catalog.
    /// </summary>
    public AcmeServerHarness WithDatabaseMeasuredByTheEngine()
    {
        _databaseMeasuredByTheEngine = true;

        return this;
    }

    /// <summary>
    /// Puts an EF Core interceptor on every context the ACME Server opens: how a test steps in
    /// between two statements, the way a second farm node's writes would land.
    /// </summary>
    public AcmeServerHarness WithDatabaseInterceptor(IInterceptor interceptor)
    {
        _databaseInterceptors.Add(interceptor);

        return this;
    }

    /// <summary>
    /// Gives every context the ACME Server opens a database connection of its own, as on SQL
    /// Server, instead of the fast suite's one SQLite connection: for a test whose requests run at
    /// the same time, which that one connection cannot serve from several threads at once.
    /// </summary>
    public AcmeServerHarness WithConnectionPerContext()
    {
        _connectionPerContext = true;

        return this;
    }

    /// <summary>
    /// Adds a work unit of the test's own after the ACME Server's: to the discovery cycle when it is
    /// an <see cref="IDiscoveryWorkUnit"/>, to the background cycle otherwise.
    /// </summary>
    public AcmeServerHarness WithWorkUnit(IBackgroundWorkUnit workUnit)
    {
        _workUnits.Add(workUnit is IDiscoveryWorkUnit discoveryWorkUnit
            ? ServiceDescriptor.Singleton(discoveryWorkUnit)
            : ServiceDescriptor.Singleton(workUnit));

        return this;
    }

    /// <summary>
    /// Runs the ACME Server on <paramref name="clock"/> in place of <see cref="Clock"/>: for a test
    /// that sets the host's clock back, which <see cref="Clock"/> cannot stand in for, because its
    /// timestamp follows its wall clock back with it.
    /// </summary>
    public AcmeServerHarness WithClock(TimeProvider clock)
    {
        _clock = clock;

        return this;
    }

    /// <summary>Overrides one configuration value, for tests about configuration itself.</summary>
    public AcmeServerHarness WithSetting(string key, string? value)
    {
        _settings[key] = value;

        return this;
    }

    /// <summary>
    /// Sets one list setting the way a JSON array in a settings file does, one key per index: for
    /// tests about a list setting. No items is the empty list, which is what an empty value or an
    /// empty array in a settings file reads as. A list set before is replaced whole.
    /// </summary>
    public AcmeServerHarness WithList(string key, params string[] items)
    {
        foreach (string set in _settings.Keys.Where(set => set.StartsWith(key + ":", StringComparison.OrdinalIgnoreCase)).ToList())
        {
            _settings.Remove(set);
        }

        _settings.Remove(key);

        if (items.Length is 0)
        {
            _settings[key] = string.Empty;
        }

        for (int index = 0; index < items.Length; index++)
        {
            _settings[$"{key}:{index}"] = items[index];
        }

        return this;
    }

    /// <summary>
    /// Adds a settings file on disk as the deployment's layer, above every other setting, read and
    /// watched the way the ACME Server reads its own: for tests about saving the file.
    /// </summary>
    public AcmeServerHarness WithSettingsFile(SettingsFileOnDisk file)
    {
        _settingsFile = file;

        return this;
    }

    /// <summary>Puts one Certification Authority and its Certificate Templates in Active Directory.</summary>
    public AcmeServerHarness WithCertificationAuthority(
        string name,
        params CertificateTemplateSpec[] certificateTemplates)
    {
        ActiveDirectory.AddCertificationAuthority(name, certificateTemplates);
        CertificationAuthorityClient.ConfigurationStrings[name] = ConfigurationStringOf(name);

        return this;
    }

    /// <summary>The configuration string the faked ADCS addresses a Certification Authority by.</summary>
    public static string ConfigurationStringOf(string certificationAuthorityName) =>
        $"ca.example.test\\{certificationAuthorityName}";

    /// <summary>
    /// Leaves one Challenge validator out of the build, to stand in for a build that never had
    /// it: ADR 0008 derives what an Authorization offers from the validators registered.
    /// </summary>
    public AcmeServerHarness WithoutChallengeValidator<TValidator>()
        where TValidator : IChallengeValidator
    {
        _withoutValidators.Add(typeof(TValidator));

        return this;
    }

    /// <summary>
    /// Runs the background cycle to completion, the way its hosted service would, and then has the
    /// Validation engine attempt every Challenge that is due, each once, the way its loop would
    /// between two ticks. The report is the background cycle's.
    /// </summary>
    public async Task<BackgroundCycleReport> RunBackgroundCycleAsync(CancellationToken cancellationToken)
    {
        BackgroundCycleReport report;

        await using (AsyncServiceScope scope = Services.CreateAsyncScope())
        {
            report = await scope.ServiceProvider
                .GetRequiredService<IBackgroundCycle>()
                .RunOnceAsync(cancellationToken);
        }

        await Services.GetRequiredService<ValidationPool>().RunOnceAsync(cancellationToken);

        return report;
    }

    /// <summary>Runs the background cycle and then the discovery cycle, each to completion: what both hosted services do in a deployment. The report carries both cycles' outcomes.</summary>
    public async Task<BackgroundCycleReport> RunAllCyclesAsync(CancellationToken cancellationToken)
    {
        BackgroundCycleReport background = await RunBackgroundCycleAsync(cancellationToken);
        BackgroundCycleReport discovery = await RunDiscoveryCycleAsync(cancellationToken);

        return new BackgroundCycleReport([.. background.Outcomes, .. discovery.Outcomes]);
    }

    /// <summary>Runs the discovery cycle to completion, the way its hosted service would: the discovery refresh and the probes, side by side.</summary>
    public async Task<BackgroundCycleReport> RunDiscoveryCycleAsync(CancellationToken cancellationToken) =>
        await Services.GetRequiredService<IDiscoveryCycle>().RunOnceAsync(cancellationToken);

    /// <summary>
    /// Changes one setting the way editing the settings file does, and lets the configuration
    /// reload once: what one save of the file makes the file watcher trigger in a deployment.
    /// </summary>
    public void ReloadConfiguration(string key, string? value) =>
        ReloadSettings(new Dictionary<string, string?> { [key] = value });

    /// <summary>
    /// Changes several settings in one edit of the settings file, and lets the configuration
    /// reload once: how a test shows what one reload does with an accepted and a rejected change.
    /// </summary>
    public void ReloadSettings(IReadOnlyDictionary<string, string?> settings)
    {
        ReloadableMemoryConfigurationProvider memory = ReloadableSettings();

        foreach ((string key, string? value) in settings)
        {
            memory.Set(key, value);
        }

        memory.Reload();
    }

    /// <summary>
    /// Changes one list setting the way editing the settings file does, one key per index, and lets
    /// the configuration reload once. It writes the indices it is given and removes none, so it
    /// lengthens a list or rewrites its items, never shortens it.
    /// </summary>
    public void ReloadList(string key, params string[] items)
    {
        ReloadableMemoryConfigurationProvider memory = ReloadableSettings();

        for (int index = 0; index < items.Length; index++)
        {
            memory.Set($"{key}:{index}", items[index]);
        }

        memory.Reload();
    }

    // IConfigurationRoot.Reload() would load every provider again, and each settings file provider
    // signals a reload at the end of its load, so the root would signal once per provider and once
    // more. The in-memory source signals once, through the root's reload token, as one save of a
    // settings file does.
    private ReloadableMemoryConfigurationProvider ReloadableSettings()
    {
        IConfigurationRoot configuration = Services.GetRequiredService<IConfiguration>() as IConfigurationRoot ?? throw new InvalidOperationException("The configuration is not reloadable.");

        return configuration.Providers.OfType<ReloadableMemoryConfigurationProvider>().Single();
    }

    /// <summary>
    /// Every client the harness hands out goes through the <see cref="ProblemDisclosureGuard"/>,
    /// so that no test can read a problem document that discloses what ADR 0086 keeps from a
    /// client. Hides the factory's own, which is not virtual; the harness is always held as what
    /// it is.
    /// </summary>
    public new HttpClient CreateClient() => CreateDefaultClient();

    /// <inheritdoc cref="CreateClient"/>
    public new HttpClient CreateDefaultClient(params DelegatingHandler[] handlers) =>
        base.CreateDefaultClient([new ProblemDisclosureGuard(this), new RequestTargetHandler(), .. handlers]);

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");

        // The factory's own content root is the path the server project had on the machine that built
        // the tests, written into MvcTestingAppManifest.json at build time. The lab runs binaries a CI
        // runner built, unpacked over the sources somewhere else (build/Build-ElevatedTiersBundle.ps1),
        // where that path does not exist and the host fails to start. The working tree above the
        // binaries holds the same directory wherever it is.
        builder.UseContentRoot(ServerContentRoot);

        // The entry point reads the Diagnostic Log's own settings while it is building the logger,
        // before the application's configuration sources are added, so every setting goes into the
        // host's configuration too, where that early read finds it. The in-memory source below is
        // the one a reload changes, and it is added last, so it still decides.
        foreach (KeyValuePair<string, string?> setting in _settings)
        {
            builder.UseSetting(setting.Key, setting.Value);
        }

        builder.ConfigureAppConfiguration(configuration =>
        {
            configuration.Add(new ReloadableMemoryConfigurationSource(_settings));

            if (_settingsFile is not null)
            {
                configuration.Add(_settingsFile.Source());
            }
        });

        builder.ConfigureTestServices(services =>
        {
            // EF Core accumulates option configurations, so the deployment's SQL Server one has
            // to go before the test's database is added or the context ends up with two providers.
            services.RemoveAll<IDbContextOptionsConfiguration<AcmeDbContext>>();
            services.RemoveAll<DbContextOptions<AcmeDbContext>>();
            services.RemoveAll<DbContextOptions>();
            services.RemoveAll<AcmeDbContext>();
            services.AddDbContext<AcmeDbContext>(builder =>
            {
                if (_databaseUnreachable)
                {
                    ConfigureUnreachableDatabase(builder);
                }
                else if (_connectionPerContext)
                {
                    _database.ConfigureWithConnectionPerContext(builder);
                }
                else
                {
                    _database.Configure(builder);
                }

                builder.AddInterceptors(_databaseInterceptors);

                if (_databaseDownAtStart)
                {
                    builder.AddInterceptors(DatabaseOutage);
                }
            });

            // The guard that keeps auditing from failing an operation stays in the pipeline; only
            // the sink behind it is replaced, and the registration check it depends on.
            services.RemoveAllKeyed<IAuditSink>(AcmeServerServiceCollectionExtensions.AuditSinkTransportKey);
            services.AddKeyedSingleton<IAuditSink>(
                AcmeServerServiceCollectionExtensions.AuditSinkTransportKey,
                AuditSink);
            services.RemoveAll<IAuditChannelRegistration>();
            services.AddSingleton<IAuditChannelRegistration>(AuditChannelRegistration);

            // The flood control stays; only the Admin channel behind it is replaced.
            services.RemoveAll<IAdminEventSink>();
            services.AddSingleton<IAdminEventSink>(AdminEventSink);

            // The file sink goes and the capture takes its place; the standard logging filters
            // stay in front of both, as they are in a deployment.
            services.RemoveAll<ILoggerProvider>();
            services.AddSingleton<ILoggerProvider>(Log);

            services.RemoveAll<IActiveDirectoryReader>();
            services.AddSingleton<IActiveDirectoryReader>(ActiveDirectory);

            services.RemoveAll<IEnrollmentIdentityToken>();
            services.AddSingleton<IEnrollmentIdentityToken>(ActiveDirectory);

            // The COM seam goes too, so that no test can reach ADCS by resolving it.
            services.RemoveAll<ICertificationAuthorityInterop>();
            services.RemoveAll<ICertificationAuthorityClient>();
            services.AddSingleton<ICertificationAuthorityClient>(CertificationAuthorityClient);

            services.RemoveAll<IDnsResolver>();
            services.AddSingleton<IDnsResolver>(DnsResolver);

            services.RemoveAll<IHostDomainName>();
            services.AddSingleton<IHostDomainName>(HostDomain);

            services.RemoveAll<IHttpsCertificateReader>();
            services.AddSingleton<IHttpsCertificateReader>(HttpsBinding);

            if (!_databaseMeasuredByTheEngine)
            {
                services.RemoveAll<IDatabaseSizeProbe>();
                services.AddSingleton<IDatabaseSizeProbe>(DatabaseSize);
            }

            services.RemoveAll<IWorkUnitLock>();
            services.AddSingleton<IWorkUnitLock>(WorkUnitLock);

            services.RemoveAll<IOutboundHttpProbe>();
            services.AddSingleton<IOutboundHttpProbe>(OutboundHttpProbe);

            services.RemoveAll<ITlsAlpnProbe>();
            services.AddSingleton<ITlsAlpnProbe>(TlsAlpnProbe);

            // So that no test asks the network where a server owner's host is.
            services.RemoveAll<IAddressResolver>();
            services.AddSingleton<IAddressResolver>(AddressResolver);

            services.RemoveAll<IHostAddressSource>();
            services.AddSingleton<IHostAddressSource>(HostAddresses);

            services.RemoveAll<IRequestAgentCertificateStore>();
            services.AddSingleton<IRequestAgentCertificateStore>(RequestAgentCertificates);

            services.RemoveAll<IKeyAlgorithmSupport>();
            services.AddSingleton<IKeyAlgorithmSupport>(KeySupport);

            services.RemoveAll<TimeProvider>();
            services.AddSingleton(_clock ?? Clock);

            services.AddSingleton<IStartupFilter>(new RemoteAddressStartupFilter(this));
            services.AddSingleton<IStartupFilter>(new RequestTargetStartupFilter(this));
            services.AddSingleton<IStartupFilter>(new DroppedPostStartupFilter(this));

            // First of every hosted service, so that the schema is there before the ACME Server's
            // startup checks look for it, the way the installer puts it there before the site
            // starts (ADR 0029).
            services.Insert(0, ServiceDescriptor.Singleton<IHostedService>(
                provider => new SchemaCreatingHostedService(this, provider)));

            // The schedule goes, not the work: tests invoke RunBackgroundCycleAsync and RunDiscoveryCycleAsync instead, and the
            // first of them has the Validation engine attempt what is due. The
            // registration is dropped rather than switched off by a setting, so that the ACME
            // Server carries no configuration knob that exists only for the tests.
            foreach (ServiceDescriptor scheduled in services
                .Where(descriptor => descriptor.ImplementationType == typeof(BackgroundCycleHostedService)
                    || descriptor.ImplementationType == typeof(DiscoveryCycleHostedService)
                    || descriptor.ImplementationType == typeof(ValidationHostedService))
                .ToArray())
            {
                services.Remove(scheduled);
            }

            foreach (ServiceDescriptor validator in services
                .Where(descriptor => descriptor.ImplementationType is Type type && _withoutValidators.Contains(type))
                .ToArray())
            {
                services.Remove(validator);
            }

            foreach (ServiceDescriptor workUnit in _workUnits)
            {
                services.Add(workUnit);
            }
        });
    }

    protected override IHost CreateHost(IHostBuilder builder)
    {
        IHost host = builder.Build();

        try
        {
            host.Start();
        }
        catch (ObjectDisposedException)
        {
            // The entry point refused to start and disposed its host before the deferred host had
            // asked it for the application lifetime: a race inside the test host that would hide
            // the real failure behind this one. The deferred host's own start task carries it.
            (host.GetType().GetField("_hostStartedTcs", BindingFlags.Instance | BindingFlags.NonPublic)?.GetValue(host) as TaskCompletionSource)?
                .Task.GetAwaiter().GetResult();

            throw;
        }

        return host;
    }

    /// <summary>
    /// Creates the schema the ACME Server is about to check for, and records as applied whatever a
    /// test said instead — standing in for a deployment whose upgrade was never run, or whose
    /// database a later version made. Called from <see cref="SchemaCreatingHostedService"/>.
    /// </summary>
    internal void CreateSchema(IServiceProvider services)
    {
        if (_databaseUnreachable)
        {
            return;
        }

        using IServiceScope scope = services.CreateScope();
        AcmeDbContext context = scope.ServiceProvider.GetRequiredService<AcmeDbContext>();
        _database.CreateSchema(context);

        if (_appliedMigrations is string[] applied)
        {
            TestDatabaseConnection.RecordSchemaAs(context, applied);
        }

        DatabaseOutage.IsDown = _databaseDownAtStart;
    }

    /// <summary>
    /// A SQL Server on a port nothing is listening on, which is what one that is down looks like:
    /// the connection is refused rather than answered with an empty database, so nothing can be
    /// learned about the schema at all.
    /// </summary>
    private static void ConfigureUnreachableDatabase(DbContextOptionsBuilder builder) =>
        builder.UseSqlServer(
            "Server=127.0.0.1,14330;Database=TameMyCertsAcme;Integrated Security=true;Encrypt=false;" +
            "Connect Timeout=1;ConnectRetryCount=0")
            .ConfigureWarnings(TestDatabaseConnection.FailOnUnorderedRowLimiting);

    private static string CreateDiagnosticLogDirectory()
    {
        string directory = Path.Combine(
            Path.GetTempPath(), "tamemycerts-acme-tests", "logs-" + Guid.NewGuid().ToString("N"));

        AppDomain.CurrentDomain.ProcessExit += (_, _) =>
        {
            try
            {
                Directory.Delete(directory, recursive: true);
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                // A log file still held open is not worth failing a finished test run over.
            }
        };

        return directory;
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);

        if (disposing)
        {
            _database.Dispose();
            CertificationAuthorityClient.Dispose();
        }
    }

    /// <summary>The in-memory settings that the reload methods change.</summary>
    private sealed class ReloadableMemoryConfigurationSource(IEnumerable<KeyValuePair<string, string?>> settings) : IConfigurationSource
    {
        public IConfigurationProvider Build(IConfigurationBuilder builder) =>
            new ReloadableMemoryConfigurationProvider(new MemoryConfigurationSource { InitialData = settings });
    }

    /// <summary>An in-memory provider that signals a reload on its own, without loading again.</summary>
    private sealed class ReloadableMemoryConfigurationProvider(MemoryConfigurationSource source) : MemoryConfigurationProvider(source)
    {
        public void Reload() => OnReload();
    }
}
