using System.Reflection;
using System.Reflection.Emit;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Ports;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.Tests.Fakes;

namespace TameMyCerts.Acme.Server.Tests.Auditing;

/// <summary>The auditor at the edges the hosted application does not reach: what a version is, and disposal before the host starts and before it stops.</summary>
public sealed class ServiceLifecycleAuditorTests
{
    [Fact]
    public void The_version_is_the_informational_one_when_the_build_stamped_it()
    {
        Assert.Equal(
            typeof(ServiceLifecycleAuditor).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()!.InformationalVersion,
            ServiceLifecycleAuditor.Version);
        Assert.Contains("Windows", ServiceLifecycleAuditor.Platform);
    }

    [Fact]
    public void Without_an_informational_version_the_assembly_version_is_used_which_a_loaded_assembly_always_has()
    {
        var versioned = AssemblyBuilder.DefineDynamicAssembly(new AssemblyName("Probe") { Version = new Version(2, 1, 0, 0) }, AssemblyBuilderAccess.Run);
        var unversioned = AssemblyBuilder.DefineDynamicAssembly(new AssemblyName("Probe"), AssemblyBuilderAccess.Run);

        Assert.Equal("2.1.0.0", ServiceLifecycleAuditor.DescribeVersion(versioned));
        Assert.Equal("0.0.0.0", ServiceLifecycleAuditor.DescribeVersion(unversioned));
    }

    [Theory]
    [InlineData(false, 1)]
    [InlineData(true, 0)]
    public async Task A_disposed_auditor_no_longer_writes_the_start_event(bool disposed, int startEvents)
    {
        FakeAuditSink audit = new();
        using StartableLifetime lifetime = new();
        ServiceLifecycleAuditor auditor = new(
            lifetime,
            new ConfigurationBuilder().Build(),
            new EmptyCatalog(),
            audit,
            new CorrelationContext(NullLogger<CorrelationContext>.Instance),
            NullLogger<ServiceLifecycleAuditor>.Instance);
        await auditor.StartAsync(TestContext.Current.CancellationToken);

        if (disposed)
        {
            auditor.Dispose();
        }

        lifetime.Start();

        Assert.Equal(startEvents, audit.Of(AuditEvents.ServiceStarted).Count);
    }

    [Theory]
    [InlineData(false, 1)]
    [InlineData(true, 0)]
    public async Task A_disposed_auditor_no_longer_writes_the_stop_event(bool disposed, int stopEvents)
    {
        FakeAuditSink audit = new();
        using StoppableLifetime lifetime = new();
        ServiceLifecycleAuditor auditor = new(
            lifetime,
            new ConfigurationBuilder().Build(),
            new EmptyCatalog(),
            audit,
            new CorrelationContext(NullLogger<CorrelationContext>.Instance),
            NullLogger<ServiceLifecycleAuditor>.Instance);
        await auditor.StartAsync(TestContext.Current.CancellationToken);

        if (disposed)
        {
            auditor.Dispose();
        }

        lifetime.StopApplication();

        Assert.Equal(stopEvents, audit.Of(AuditEvents.ServiceStopped).Count);
    }

    private sealed class StartableLifetime : IHostApplicationLifetime, IDisposable
    {
        private readonly CancellationTokenSource _started = new();

        public CancellationToken ApplicationStarted => _started.Token;

        public CancellationToken ApplicationStopping => CancellationToken.None;

        public CancellationToken ApplicationStopped => CancellationToken.None;

        public void Start() => _started.Cancel();

        public void StopApplication()
        {
        }

        public void Dispose() => _started.Dispose();
    }

    private sealed class StoppableLifetime : IHostApplicationLifetime, IDisposable
    {
        private readonly CancellationTokenSource _stopping = new();

        public CancellationToken ApplicationStarted => CancellationToken.None;

        public CancellationToken ApplicationStopping => _stopping.Token;

        public CancellationToken ApplicationStopped => CancellationToken.None;

        public void StopApplication() => _stopping.Cancel();

        public void Dispose() => _stopping.Dispose();
    }

    private sealed class EmptyCatalog : ICertificationAuthorityCatalog
    {
        public IReadOnlyList<Domain.Directory.CertificationAuthority> CertificationAuthorities { get; } = [];
    }
}
