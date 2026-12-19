using DnsClient;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using TameMyCerts.Acme.CertificationAuthority;
using TameMyCerts.Acme.CertificationAuthority.Interop;
using TameMyCerts.Acme.DirectoryServices;
using TameMyCerts.Acme.DirectoryServices.Ports;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Domain.Ports;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Persistence.Capacity;
using TameMyCerts.Acme.Persistence.SqlServer;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.Composition;
using TameMyCerts.Acme.Server.Health;
using TameMyCerts.Acme.Server.Hosting;
using TameMyCerts.Acme.Server.Logging;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Tests;
using TameMyCerts.Acme.Validation;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Server.Tests;

/// <summary>
/// The seam itself: the harness hosts the real application, substitutes every port that leaves the
/// process, runs persistence on SQLite, and drives background work by invocation rather than by
/// waiting. Later tickets build on exactly this, so what it does has to be true.
/// </summary>
public sealed class SeamTests
{
    [Fact]
    public async Task Background_work_is_driven_by_explicit_invocation_rather_than_by_a_timer()
    {
        using AcmeServerHarness harness = new();

        BackgroundCycleReport report = await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        Assert.True(report.Succeeded);
        Type[] running = [.. harness.Services.GetServices<IHostedService>().Select(service => service.GetType())];
        Assert.DoesNotContain(typeof(BackgroundCycleHostedService), running);
        Assert.DoesNotContain(typeof(DiscoveryCycleHostedService), running);
        Assert.DoesNotContain(typeof(ValidationHostedService), running);
    }

    [Fact]
    public void A_deployment_still_gets_a_schedule_even_though_tests_drive_the_cycle_directly()
    {
        // The harness drops the hosted service, not the schedule's configuration: the interval a
        // deployment runs on is part of what this ticket ships, so it is asserted rather than
        // left to whatever the last edit happened to leave behind.
        using AcmeServerHarness harness = new();

        BackgroundCycleOptions options = harness.Services
            .GetRequiredService<IOptions<BackgroundCycleOptions>>()
            .Value;

        Assert.Equal(TimeSpan.FromSeconds(30), options.Interval);
    }

    [Fact]
    public async Task Persistence_runs_against_SQLite_unless_the_suite_is_pointed_at_a_SQL_Server()
    {
        // The same suite runs on SQL Server Express in CI (ADR 0006), and the choice is the
        // environment's, not the harness's: nothing in the ACME Server knows which it is on.
        using AcmeServerHarness harness = new();

        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();
        AcmeDbContext database = scope.ServiceProvider.GetRequiredService<AcmeDbContext>();

        Assert.Equal(
            TestDatabaseConnection.SqlServer is null
                ? "Microsoft.EntityFrameworkCore.Sqlite"
                : "Microsoft.EntityFrameworkCore.SqlServer",
            database.Database.ProviderName);
        Assert.True(await database.Database.CanConnectAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public void Every_port_that_leaves_the_process_resolves_to_the_harness_fake()
    {
        using AcmeServerHarness harness = new();

        Assert.Same(harness.ActiveDirectory, harness.Services.GetRequiredService<IActiveDirectoryReader>());
        Assert.Same(harness.ActiveDirectory, harness.Services.GetRequiredService<IEnrollmentIdentityToken>());
        Assert.Same(
            harness.CertificationAuthorityClient,
            harness.Services.GetRequiredService<ICertificationAuthorityClient>());
        Assert.Same(harness.DnsResolver, harness.Services.GetRequiredService<IDnsResolver>());
        Assert.Same(harness.OutboundHttpProbe, harness.Services.GetRequiredService<IOutboundHttpProbe>());
        Assert.Same(harness.DatabaseSize, harness.Services.GetRequiredService<IDatabaseSizeProbe>());
        Assert.Same(harness.WorkUnitLock, harness.Services.GetRequiredService<IWorkUnitLock>());
        Assert.Same(
            harness.RequestAgentCertificates,
            harness.Services.GetRequiredService<IRequestAgentCertificateStore>());
        Assert.Same(harness.Clock, harness.Services.GetRequiredService<TimeProvider>());
    }

    [Fact]
    public void A_deployment_reads_Request_Agent_Certificates_from_the_local_machine_store()
    {
        // The harness substitutes the store, so the registration a deployment runs on is asserted
        // on the composition itself.
        ServiceCollection services = new();

        services.AddAcmeServer(new ConfigurationBuilder().Build());

        Assert.Equal(
            typeof(WindowsRequestAgentCertificateStore),
            Assert.Single(services, descriptor => descriptor.ServiceType == typeof(IRequestAgentCertificateStore)).ImplementationType);
    }

    [Fact]
    public void A_deployment_measures_the_database_from_SQL_Servers_catalog()
    {
        // The harness substitutes the probe, so the registration a deployment runs on is
        // asserted on the composition itself.
        ServiceCollection services = new();

        services.AddAcmeServer(new ConfigurationBuilder().Build());

        Assert.Equal(
            typeof(SqlServerDatabaseSizeProbe),
            Assert.Single(services, descriptor => descriptor.ServiceType == typeof(IDatabaseSizeProbe)).ImplementationType);
    }

    [Fact]
    public void A_deployment_takes_the_maintenance_units_lock_from_SQL_Server()
    {
        // The harness substitutes the lock, so the registration a deployment runs on is asserted
        // on the composition itself.
        ServiceCollection services = new();

        services.AddAcmeServer(new ConfigurationBuilder().Build());

        Assert.Equal(
            typeof(SqlServerWorkUnitLock),
            Assert.Single(services, descriptor => descriptor.ServiceType == typeof(IWorkUnitLock)).ImplementationType);
    }

    [Theory]
    [InlineData(typeof(IActiveDirectoryReader), typeof(LdapActiveDirectoryReader))]
    [InlineData(typeof(IEnrollmentIdentityToken), typeof(WindowsEnrollmentIdentityToken))]
    [InlineData(typeof(IKeyAlgorithmSupport), typeof(PlatformKeyAlgorithmSupport))]
    [InlineData(typeof(IHostAddressSource), typeof(PlatformHostAddressSource))]
    [InlineData(typeof(IHostDomainName), typeof(PlatformHostDomainName))]
    [InlineData(typeof(IHttpsCertificateReader), typeof(LoopbackHttpsCertificateReader))]
    public void A_deployment_reaches_the_platform_through_its_adapter(Type port, Type adapter)
    {
        // The harness substitutes each of these ports, so the registration a deployment runs on is
        // asserted on the composition itself.
        ServiceCollection services = new();

        services.AddAcmeServer(new ConfigurationBuilder().Build());

        Assert.Equal(adapter, Assert.Single(services, descriptor => descriptor.ServiceType == port).ImplementationType);
    }

    [Fact]
    public void A_deployment_validates_its_settings_at_the_start_through_the_one_validator_that_reports_a_refusal()
    {
        // The host resolves one startup validator; the composition replaces the one the options
        // register with the wrapper that makes a refusal an Admin Event, rather than adding a second.
        ServiceCollection services = new();

        services.AddAcmeServer(new ConfigurationBuilder().Build());

        ServiceDescriptor validator = Assert.Single(services, descriptor => descriptor.ServiceType == typeof(IStartupValidator));
        Assert.Null(validator.ImplementationType);
        Assert.NotNull(validator.ImplementationFactory);
    }

    [Fact]
    public void A_deployment_asks_the_hosts_resolvers_through_one_lookup_client()
    {
        // The harness substitutes the resolver above it, so nothing in the suite resolves the
        // client; it is asserted on the composition itself.
        ServiceCollection services = new();

        services.AddAcmeServer(new ConfigurationBuilder().Build());

        ServiceDescriptor client = Assert.Single(services, descriptor => descriptor.ServiceType == typeof(ILookupClient));
        Assert.Equal(ServiceLifetime.Singleton, client.Lifetime);
        Assert.IsType<LookupClient>(client.ImplementationInstance);
        Assert.Equal(
            typeof(DnsClientResolver),
            Assert.Single(services, descriptor => descriptor.ServiceType == typeof(IDnsResolver)).ImplementationType);
    }

    [Fact]
    public void The_background_cycle_sweeps_the_Diagnostic_Log()
    {
        using AcmeServerHarness harness = new();
        using IServiceScope scope = harness.Services.CreateScope();

        Assert.Single(scope.ServiceProvider.GetServices<IBackgroundWorkUnit>().OfType<DiagnosticLogSweepWorkUnit>());
    }

    [Fact]
    public void A_deployment_reaches_the_Certification_Authority_over_COM()
    {
        // The harness substitutes the port, so the registration a deployment runs on is asserted
        // on the composition itself: the translation over the COM seam, and the seam behind it.
        ServiceCollection services = new();

        services.AddAcmeServer(new ConfigurationBuilder().Build());

        Assert.Equal(
            typeof(CertificationAuthorityClient),
            Assert.Single(services, descriptor => descriptor.ServiceType == typeof(ICertificationAuthorityClient)).ImplementationType);
        Assert.Equal(
            typeof(ComCertificationAuthorityInterop),
            Assert.Single(services, descriptor => descriptor.ServiceType == typeof(ICertificationAuthorityInterop)).ImplementationType);
    }

    [Fact]
    public void The_audit_sink_a_caller_resolves_is_the_one_that_cannot_fail_an_operation()
    {
        // ADR 0009 puts the guarantee in the composition, not in each sink: the harness substitutes
        // the transport, and the guard stays in front of it.
        using AcmeServerHarness harness = new();
        harness.AuditSink.ThrowOnWrite = new InvalidOperationException("the channel is not registered");

        IAuditSink sink = harness.Services.GetRequiredService<IAuditSink>();

        Assert.IsType<GuardedAuditSink>(sink);
        sink.Write(AuditEvents.ServiceStoppedEvent(AuditEnvelope.ForService("test")));
        Assert.True(harness.Services.GetRequiredService<LoggingHealth>().AuditSink.IsDegraded);
    }

    [Fact]
    public void Audit_Events_written_through_the_port_reach_the_harness()
    {
        using AcmeServerHarness harness = new();
        AuditEvent auditEvent = AuditEvents.ServiceStoppedEvent(AuditEnvelope.ForService("test"));

        harness.Services.GetRequiredService<IAuditSink>().Write(auditEvent);

        Assert.Contains(auditEvent, harness.AuditSink.Written);
    }

    [Fact]
    public void A_deployment_writes_Audit_Events_to_the_Event_Log_channel_and_checks_its_registration()
    {
        // The harness substitutes both, so the registrations a deployment runs on are asserted on
        // the composition itself.
        ServiceCollection services = new();

        services.AddAcmeServer(new ConfigurationBuilder().Build());

        Assert.Equal(
            typeof(EventLogAuditSink),
            Assert.Single(services, descriptor => descriptor.ServiceKey is AcmeServerServiceCollectionExtensions.AuditSinkTransportKey).KeyedImplementationType);
        Assert.Equal(
            typeof(EventLogAuditChannelRegistration),
            Assert.Single(services, descriptor => descriptor.ServiceType == typeof(IAuditChannelRegistration)).ImplementationType);
    }

    [Fact]
    public void A_deployment_writes_Admin_Events_to_the_Event_Log_channel_behind_the_flood_control()
    {
        // The harness substitutes the sink, so the registration a deployment runs on is asserted on
        // the composition itself.
        ServiceCollection services = new();

        services.AddAcmeServer(new ConfigurationBuilder().Build());

        Assert.Equal(
            typeof(EventLogAdminEventSink),
            Assert.Single(services, descriptor => descriptor.ServiceType == typeof(IAdminEventSink)).ImplementationType);
        Assert.Single(services, descriptor => descriptor.ServiceType == typeof(AdminEventFloodControl) && descriptor.Lifetime == ServiceLifetime.Singleton);
        Assert.Contains(services, descriptor => descriptor.ImplementationType == typeof(AdminEventSuppressionWorkUnit));
    }

    [Fact]
    public void The_running_ACME_Server_writes_Admin_Events_through_the_flood_control_to_the_substituted_sink()
    {
        using AcmeServerHarness harness = new();
        AdminEventFloodControl floodControl = harness.Services.GetRequiredService<AdminEventFloodControl>();
        AdminEvent summary = AdminEvents.AdminEventsSuppressedEvent(DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch, new Dictionary<int, int> { [6001] = 1 });

        Assert.Equal(AdminEventWriteOutcome.Written, floodControl.Occur(summary));

        Assert.Equal([summary], harness.AdminEventSink.Written);
    }

    [Fact]
    public void A_deployment_resolves_DNS_with_DnsClient_and_hands_Audit_Events_to_ETW()
    {
        // The harness substitutes both, so the registrations a deployment runs on are asserted on
        // the composition itself.
        ServiceCollection services = new();

        services.AddAcmeServer(new ConfigurationBuilder().Build());

        Assert.Equal(
            typeof(DnsClientResolver),
            Assert.Single(services, descriptor => descriptor.ServiceType == typeof(IDnsResolver)).ImplementationType);
        Assert.Equal(
            typeof(EtwAuditEventTransport),
            Assert.Single(services, descriptor => descriptor.ServiceType == typeof(IAuditEventTransport)).ImplementationType);
    }

    [Fact]
    public void A_deployment_runs_both_cycles_and_the_Validation_engine_as_hosted_services()
    {
        // The harness drops the two cycle services and the Validation engine's loop and drives
        // them itself, so the registrations a deployment runs on are asserted on the composition
        // itself.
        ServiceCollection services = new();

        services.AddAcmeServer(new ConfigurationBuilder().Build());

        Type?[] hosted = [.. services.Where(descriptor => descriptor.ServiceType == typeof(IHostedService)).Select(descriptor => descriptor.ImplementationType)];
        Assert.Contains(typeof(BackgroundCycleHostedService), hosted);
        Assert.Contains(typeof(DiscoveryCycleHostedService), hosted);
        Assert.Contains(typeof(ValidationHostedService), hosted);
        Assert.Single(services, descriptor => descriptor.ServiceType == typeof(ValidationPool) && descriptor.Lifetime == ServiceLifetime.Singleton);
        Assert.Single(services, descriptor => descriptor.ServiceType == typeof(BackgroundCycleScheduler));
        Assert.Single(services, descriptor => descriptor.ServiceType == typeof(DiscoveryCycleScheduler));
    }

    [Fact]
    public void A_deployment_runs_on_the_system_clock()
    {
        // The harness substitutes the clock, so the registration a deployment runs on is asserted
        // on the composition itself.
        ServiceCollection services = new();

        services.AddAcmeServer(new ConfigurationBuilder().Build());

        Assert.Same(
            TimeProvider.System,
            Assert.Single(services, descriptor => descriptor.ServiceType == typeof(TimeProvider)).ImplementationInstance);
    }

    [Fact]
    public void A_deployment_probes_tls_alpn_01_and_resolves_Validation_Targets_through_the_platform()
    {
        // The harness substitutes both, so the registrations a deployment runs on are asserted on
        // the composition itself.
        ServiceCollection services = new();

        services.AddAcmeServer(new ConfigurationBuilder().Build());

        Assert.Equal(
            typeof(TlsAlpnProbe),
            Assert.Single(services, descriptor => descriptor.ServiceType == typeof(ITlsAlpnProbe)).ImplementationType);
        Assert.Equal(
            typeof(PlatformAddressResolver),
            Assert.Single(services, descriptor => descriptor.ServiceType == typeof(IAddressResolver)).ImplementationType);
    }

    [Fact]
    public async Task A_deployment_keeps_its_data_on_the_SQL_Server_the_connection_string_names()
    {
        // The harness substitutes the database, so the context a deployment runs on is built from
        // the composition itself. Nothing connects: the provider and the server are what is asked.
        const string connectionString = "Server=(local);Database=TameMyCertsAcme;Integrated Security=true;Encrypt=true";
        ServiceCollection services = new();
        services.AddAcmeServer(new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Acme:BaseUrl"] = AcmeServerHarness.BaseUrl,
                ["Acme:ConnectionString"] = connectionString,
            })
            .Build());
        await using ServiceProvider provider = services.BuildServiceProvider();
        await using AsyncServiceScope scope = provider.CreateAsyncScope();

        AcmeDbContext database = scope.ServiceProvider.GetRequiredService<AcmeDbContext>();

        Assert.Equal("Microsoft.EntityFrameworkCore.SqlServer", database.Database.ProviderName);
        SqlConnectionStringBuilder used = new(database.Database.GetConnectionString());
        Assert.Equal("(local)", used.DataSource);
        Assert.Equal("TameMyCertsAcme", used.InitialCatalog);
    }
}
