using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Validation;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Server.Tests.Health;

/// <summary>
/// The host's own resolvers are probed with a name they must answer for, the domain the host is
/// joined to, rather than judged by client lookups: Admin Event 6423 after three probes without a
/// usable answer (none at all, SERVFAIL or REFUSED; NXDOMAIN is an answer), 6424 at the next one, and
/// no client's zone counts (ADR 0009).
/// </summary>
public sealed class ResolverSelfProbeTests
{
    private const string Domain = "contoso.com";

    private static ResolverSelfProbeWorkUnit Unit(AcmeServerHarness harness) =>
        harness.Services.GetServices<IBackgroundWorkUnit>().OfType<ResolverSelfProbeWorkUnit>().Single();

    private static async Task<BackgroundWorkUnitRun> ProbeAsync(AcmeServerHarness harness)
    {
        BackgroundWorkUnitRun run = await Unit(harness).RunAsync(TestContext.Current.CancellationToken);
        harness.Clock.Advance(ResolverSelfProbeWorkUnit.Interval);

        return run;
    }

    [Fact]
    public async Task Resolvers_that_do_not_answer_three_probes_in_a_row_are_reported_until_they_answer_again()
    {
        using AcmeServerHarness harness = new();
        harness.HostDomain.DomainName = Domain;
        harness.DnsResolver.ResolverFailure = new DnsQueryException(DnsQueryFailure.TimedOut, "Connection timed out to 192.0.2.53:53.");

        // Starting the ACME Server asks for the domain's name servers once, for the Query Target
        // check (6391); only the probes' own queries are counted here.
        _ = Unit(harness);
        int atStart = harness.DnsResolver.Queries.Count;

        await ProbeAsync(harness);
        await ProbeAsync(harness);

        Assert.Empty(harness.AdminEventSink.Written);

        await ProbeAsync(harness);

        AdminEvent silent = Assert.Single(harness.AdminEventSink.Written);
        Assert.Equal(AdminEvents.DnsResolversNotAnswering.Id, silent.Id);
        Assert.Equal(ResolverSelfProbeWorkUnit.Condition, silent.Condition);
        Assert.Equal("2026-03-01T12:00:00Z", silent.Field(AdminFieldNames.Since));
        Assert.Equal(Domain, silent.Field(AdminFieldNames.DomainName));
        Assert.Equal("3", silent.Field(AdminFieldNames.ConsecutiveFailures));
        Assert.Equal("Connection timed out to 192.0.2.53:53.", silent.Field(AdminFieldNames.Reason));
        Assert.All(harness.DnsResolver.Queries.Skip(atStart), query => Assert.Equal(new DnsQuery(null, Domain, DnsRecordType.A), query));

        harness.DnsResolver.ResolverFailure = null;
        await ProbeAsync(harness);

        AdminEvent answering = harness.AdminEventSink.Written[^1];
        Assert.Equal(AdminEvents.DnsResolversAnswering.Id, answering.Id);
        Assert.Equal(Domain, answering.Field(AdminFieldNames.DomainName));
        Assert.Equal("2026-03-01T12:00:00Z", answering.Field(AdminFieldNames.Since));
        Assert.Equal(2, harness.AdminEventSink.Written.Count);
    }

    [Fact]
    public async Task A_host_that_leaves_its_domain_clears_the_condition_and_starts_the_count_again()
    {
        using AcmeServerHarness harness = new();
        harness.HostDomain.DomainName = Domain;
        harness.DnsResolver.ResolverFailure = new DnsQueryException(DnsQueryFailure.TimedOut, "timed out");

        await ProbeAsync(harness);
        await ProbeAsync(harness);
        await ProbeAsync(harness);

        AdminEvent silent = Assert.Single(harness.AdminEventSink.Written);
        Assert.Equal(AdminEvents.DnsResolversNotAnswering.Id, silent.Id);

        harness.HostDomain.DomainName = null;

        Assert.Equal(BackgroundWorkUnitRun.NotDue, await ProbeAsync(harness));

        AdminEvent cleared = harness.AdminEventSink.Written[^1];
        Assert.Equal(AdminEvents.DnsResolversAnswering.Id, cleared.Id);
        Assert.Equal(ResolverSelfProbeWorkUnit.Condition, cleared.Condition);
        Assert.Equal(silent.Field(AdminFieldNames.Since), cleared.Field(AdminFieldNames.Since));
        Assert.Equal(Domain, cleared.Field(AdminFieldNames.DomainName));
        Assert.Equal(2, harness.AdminEventSink.Written.Count);

        // Rejoined, the resolvers must fail three probes in a row again before they are reported.
        harness.HostDomain.DomainName = Domain;
        await ProbeAsync(harness);
        await ProbeAsync(harness);

        Assert.Equal(2, harness.AdminEventSink.Written.Count);

        await ProbeAsync(harness);

        AdminEvent again = harness.AdminEventSink.Written[^1];
        Assert.Equal(AdminEvents.DnsResolversNotAnswering.Id, again.Id);
        Assert.Equal("3", again.Field(AdminFieldNames.ConsecutiveFailures));
        Assert.Equal(3, harness.AdminEventSink.Written.Count);
    }

    [Fact]
    public async Task A_host_that_moves_to_another_domain_clears_the_old_one_s_condition_and_starts_the_count_again()
    {
        using AcmeServerHarness harness = new();
        harness.HostDomain.DomainName = Domain;
        harness.DnsResolver.ResolverFailure = new DnsQueryException(DnsQueryFailure.TimedOut, "timed out");

        await ProbeAsync(harness);
        await ProbeAsync(harness);
        await ProbeAsync(harness);

        AdminEvent silent = Assert.Single(harness.AdminEventSink.Written);
        harness.HostDomain.DomainName = "fabrikam.com";
        string movedAt = AuditEvents.Timestamp(harness.Clock.GetUtcNow().UtcDateTime);

        await ProbeAsync(harness);

        AdminEvent cleared = harness.AdminEventSink.Written[^1];
        Assert.Equal(2, harness.AdminEventSink.Written.Count);
        Assert.Equal(AdminEvents.DnsResolversAnswering.Id, cleared.Id);
        Assert.Equal(Domain, cleared.Field(AdminFieldNames.DomainName));
        Assert.Equal(silent.Field(AdminFieldNames.Since), cleared.Field(AdminFieldNames.Since));

        await ProbeAsync(harness);
        Assert.Equal(2, harness.AdminEventSink.Written.Count);

        await ProbeAsync(harness);

        AdminEvent again = harness.AdminEventSink.Written[^1];
        Assert.Equal(AdminEvents.DnsResolversNotAnswering.Id, again.Id);
        Assert.Equal("fabrikam.com", again.Field(AdminFieldNames.DomainName));
        Assert.Equal("3", again.Field(AdminFieldNames.ConsecutiveFailures));
        Assert.Equal(movedAt, again.Field(AdminFieldNames.Since));
    }

    [Fact]
    public async Task Failures_for_the_old_domain_do_not_count_towards_the_new_one()
    {
        using AcmeServerHarness harness = new();
        harness.HostDomain.DomainName = Domain;
        harness.DnsResolver.ResolverFailure = new DnsQueryException(DnsQueryFailure.TimedOut, "timed out");

        await ProbeAsync(harness);
        await ProbeAsync(harness);
        harness.HostDomain.DomainName = "fabrikam.com";
        await ProbeAsync(harness);

        Assert.Empty(harness.AdminEventSink.Written);
    }

    [Theory]
    [InlineData(2, "The resolvers answered SERVFAIL: they could not resolve the name.")]
    [InlineData(5, "The resolvers answered REFUSED: they would not resolve the name.")]
    public async Task A_SERVFAIL_or_REFUSED_for_the_host_s_own_domain_counts_as_not_answering(int responseCode, string reason)
    {
        using AcmeServerHarness harness = new();
        harness.HostDomain.DomainName = Domain;
        harness.DnsResolver.ResolverResponseCode = responseCode;

        await ProbeAsync(harness);
        await ProbeAsync(harness);
        await ProbeAsync(harness);

        AdminEvent silent = Assert.Single(harness.AdminEventSink.Written);
        Assert.Equal(AdminEvents.DnsResolversNotAnswering.Id, silent.Id);
        Assert.Equal(reason, silent.Field(AdminFieldNames.Reason));
    }

    [Fact]
    public async Task An_NXDOMAIN_counts_as_answered()
    {
        using AcmeServerHarness harness = new();
        harness.HostDomain.DomainName = Domain;
        harness.DnsResolver.ResolverResponseCode = DnsAnswer.NameError;

        await ProbeAsync(harness);
        await ProbeAsync(harness);
        await ProbeAsync(harness);

        Assert.Empty(harness.AdminEventSink.Written);
    }

    [Fact]
    public async Task An_answer_in_between_starts_the_count_again()
    {
        using AcmeServerHarness harness = new();
        harness.HostDomain.DomainName = Domain;
        harness.DnsResolver.ResolverFailure = new DnsQueryException(DnsQueryFailure.Unreachable, "unreachable");

        await ProbeAsync(harness);
        await ProbeAsync(harness);
        harness.DnsResolver.ResolverFailure = null;
        await ProbeAsync(harness);
        harness.DnsResolver.ResolverFailure = new DnsQueryException(DnsQueryFailure.Unreachable, "unreachable");
        await ProbeAsync(harness);
        await ProbeAsync(harness);

        Assert.Empty(harness.AdminEventSink.Written);
    }

    [Fact]
    public async Task The_resolvers_are_asked_once_a_minute_and_not_at_all_on_a_host_with_no_domain()
    {
        using AcmeServerHarness harness = new();

        Assert.Equal(BackgroundWorkUnitRun.NotDue, await Unit(harness).RunAsync(TestContext.Current.CancellationToken));
        Assert.Empty(harness.DnsResolver.Queries);

        harness.HostDomain.DomainName = Domain;
        Assert.Equal(BackgroundWorkUnitRun.Ran, await Unit(harness).RunAsync(TestContext.Current.CancellationToken));
        harness.Clock.Advance(ResolverSelfProbeWorkUnit.Interval - TimeSpan.FromSeconds(1));
        Assert.Equal(BackgroundWorkUnitRun.NotDue, await Unit(harness).RunAsync(TestContext.Current.CancellationToken));
        harness.Clock.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal(BackgroundWorkUnitRun.Ran, await Unit(harness).RunAsync(TestContext.Current.CancellationToken));
        Assert.Equal(2, harness.DnsResolver.Queries.Count);
    }

    [Fact]
    public async Task A_clock_set_back_behind_the_last_probe_probes_at_once()
    {
        using AcmeServerHarness harness = new();
        harness.HostDomain.DomainName = Domain;
        _ = Unit(harness);
        int atStart = harness.DnsResolver.Queries.Count;
        await Unit(harness).RunAsync(TestContext.Current.CancellationToken);

        // The clock is set back a day, by a snapshot restore or by hand: the resolvers are probed at
        // once rather than once the clock has caught up with the last probe.
        harness.Clock.AdjustTime(harness.Clock.GetUtcNow().AddDays(-1));
        Assert.Equal(BackgroundWorkUnitRun.Ran, await Unit(harness).RunAsync(TestContext.Current.CancellationToken));

        Assert.Equal(atStart + 2, harness.DnsResolver.Queries.Count);
    }
}
