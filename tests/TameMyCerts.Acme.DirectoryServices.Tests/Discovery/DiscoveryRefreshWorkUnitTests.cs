using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.DirectoryServices.Configuration;
using TameMyCerts.Acme.DirectoryServices.Discovery;
using TameMyCerts.Acme.DirectoryServices.Ports;
using TameMyCerts.Acme.DirectoryServices.Tests.Fakes;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Domain.Directory;

namespace TameMyCerts.Acme.DirectoryServices.Tests.Discovery;

/// <summary>
/// Discovery rides the background cycle, which runs more often than Active Directory should be
/// read. The work unit refreshes only once the interval has passed since the last attempt, so an
/// administrator's change is picked up within minutes without a domain controller being asked
/// every half minute.
/// </summary>
public sealed class DiscoveryRefreshWorkUnitTests
{
    private readonly FakeActiveDirectoryReader _directory = new();
    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(2026, 3, 1, 12, 0, 0, TimeSpan.Zero));
    private readonly DiscoveryOptions _options = new();
    private readonly DiscoveryRefreshRequest _refreshRequest = new();
    private readonly DiscoveredCertificationAuthorityCatalog _catalog;
    private readonly DiscoveryRefreshWorkUnit _workUnit;

    public DiscoveryRefreshWorkUnitTests()
    {
        _catalog = new DiscoveredCertificationAuthorityCatalog(
            _directory,
            new FakeEnrollmentIdentityToken(),
            new FakeRequestAgentCertificateStore(),
            new FakeKeyAlgorithmSupport(),
            new CertificationAuthorityReachabilityMonitor(new FakeAuditSink(), new CorrelationContext(NullLogger<CorrelationContext>.Instance), NullLogger<CertificationAuthorityReachabilityMonitor>.Instance, TimeProvider.System),
            _clock,
            new FakeAuditSink(),
            new CorrelationContext(NullLogger<CorrelationContext>.Instance),
            NullLogger<DiscoveredCertificationAuthorityCatalog>.Instance);
        _workUnit = new DiscoveryRefreshWorkUnit(_catalog, new StaticOptionsMonitor<DiscoveryOptions>(_options), _refreshRequest, _clock);
    }

    private Task<BackgroundWorkUnitRun> RunAsync() => _workUnit.RunAsync(TestContext.Current.CancellationToken);

    [Fact]
    public async Task Refreshes_on_the_first_run_when_nothing_has_been_read_yet()
    {
        _directory.EnrollmentServices.Add(new EnrollmentServiceEntry("CONTOSO-ISSUING-CA", [], Sddl.GrantingEnrollToAuthenticatedUsers()));

        Assert.Equal(BackgroundWorkUnitRun.Ran, await RunAsync());

        Assert.Single(_catalog.CertificationAuthorities);
    }

    [Fact]
    public async Task Does_not_read_the_directory_again_before_the_interval_has_passed()
    {
        await RunAsync();
        _directory.EnrollmentServices.Add(new EnrollmentServiceEntry("CONTOSO-ISSUING-CA", [], Sddl.GrantingEnrollToAuthenticatedUsers()));

        _clock.Advance(TimeSpan.FromMinutes(5) - TimeSpan.FromSeconds(1));
        Assert.Equal(BackgroundWorkUnitRun.NotDue, await RunAsync());

        Assert.Empty(_catalog.CertificationAuthorities);
    }

    [Fact]
    public async Task Reads_the_directory_again_once_the_interval_has_passed()
    {
        // With the default configuration, which is the five minutes the spec names.
        await RunAsync();
        _directory.EnrollmentServices.Add(new EnrollmentServiceEntry("CONTOSO-ISSUING-CA", [], Sddl.GrantingEnrollToAuthenticatedUsers()));

        _clock.Advance(TimeSpan.FromMinutes(5));
        Assert.Equal(BackgroundWorkUnitRun.Ran, await RunAsync());

        Assert.Single(_catalog.CertificationAuthorities);
    }

    [Fact]
    public async Task Counts_the_interval_from_the_last_attempt_so_an_outage_is_not_retried_every_cycle()
    {
        _directory.Failure = new InvalidOperationException("The LDAP server is unavailable.");
        await RunAsync();
        _directory.Failure = null;
        _directory.EnrollmentServices.Add(new EnrollmentServiceEntry("CONTOSO-ISSUING-CA", [], Sddl.GrantingEnrollToAuthenticatedUsers()));

        _clock.Advance(TimeSpan.FromMinutes(1));
        await RunAsync();

        Assert.Empty(_catalog.CertificationAuthorities);
    }

    [Fact]
    public async Task A_clock_set_back_behind_the_last_attempt_reads_the_directory_at_once()
    {
        await RunAsync();
        _directory.EnrollmentServices.Add(new EnrollmentServiceEntry("CONTOSO-ISSUING-CA", [], Sddl.GrantingEnrollToAuthenticatedUsers()));

        // The clock is set back a day, by a snapshot restore or by hand: the directory is read at
        // once rather than once the clock has caught up with the last attempt.
        _clock.AdjustTime(_clock.GetUtcNow().AddDays(-1));
        Assert.Equal(BackgroundWorkUnitRun.Ran, await RunAsync());

        Assert.Single(_catalog.CertificationAuthorities);
    }

    [Fact]
    public async Task Takes_the_interval_from_the_current_configuration()
    {
        await RunAsync();
        _directory.EnrollmentServices.Add(new EnrollmentServiceEntry("CONTOSO-ISSUING-CA", [], Sddl.GrantingEnrollToAuthenticatedUsers()));
        _options.RefreshInterval = TimeSpan.FromMinutes(1);

        _clock.Advance(TimeSpan.FromMinutes(1));
        await RunAsync();

        Assert.Single(_catalog.CertificationAuthorities);
    }

    [Fact]
    public async Task A_requested_refresh_reads_the_directory_at_the_next_cycle_before_the_interval_has_passed()
    {
        await RunAsync();
        _directory.EnrollmentServices.Add(new EnrollmentServiceEntry("CONTOSO-ISSUING-CA", [], Sddl.GrantingEnrollToAuthenticatedUsers()));

        _refreshRequest.Request();
        _clock.Advance(TimeSpan.FromSeconds(15));
        Assert.Equal(BackgroundWorkUnitRun.Ran, await RunAsync());

        Assert.Single(_catalog.CertificationAuthorities);
    }

    [Fact]
    public async Task Requests_made_before_the_cycle_runs_read_the_directory_once()
    {
        await RunAsync();
        int before = _directory.Reads;

        _refreshRequest.Request();
        _refreshRequest.Request();
        _refreshRequest.Request();
        await RunAsync();
        await RunAsync();

        Assert.Equal(before + 1, _directory.Reads);
    }

    [Fact]
    public async Task A_refresh_due_anyway_answers_a_request_made_before_it()
    {
        await RunAsync();
        int before = _directory.Reads;

        _refreshRequest.Request();
        _clock.Advance(TimeSpan.FromMinutes(5));
        await RunAsync();
        await RunAsync();

        Assert.Equal(before + 1, _directory.Reads);
    }

    [Fact]
    public void Is_named_for_the_cycle_report()
    {
        Assert.Equal("Active Directory discovery", _workUnit.Name);
    }
}
