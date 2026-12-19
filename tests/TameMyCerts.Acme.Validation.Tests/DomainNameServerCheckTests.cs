using System.Net;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// The check of the Active Directory domain's name servers against the Query Targets (ADR 0045,
/// ADR 0009): raised when every address of them is excluded, cleared when one is a Query Target
/// again or the host leaves the domain, and left as it stands when the name servers cannot be
/// resolved.
/// </summary>
public sealed class DomainNameServerCheckTests
{
    private const string Domain = "corp.contoso.test";

    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(2026, 12, 5, 9, 0, 0, TimeSpan.Zero));
    private readonly FakeAdminEventSink _sink = new();
    private readonly RecordingLogger<DomainNameServerCheck> _logger = new();
    private readonly StubHostDomainName _hostDomain = new() { DomainName = "CORP.Contoso.test." };
    private readonly ValidationOptions _options = new();
    private readonly SwitchableResolver _resolver;

    public DomainNameServerCheckTests()
    {
        // Two domain controllers, one of them dual-stack, and records of other names that the
        // host's resolvers in this stub answer as well, which the check must not read.
        StubResolver dns = new StubResolver()
            .WithZone(Domain, "dc1.corp.contoso.test", IPAddress.Parse("10.0.0.10"), IPAddress.Parse("fd00::10"))
            .WithZone(Domain, "DC2.corp.contoso.test.", IPAddress.Parse("10.0.0.11"))
            .WithZone("example.test", "ns1.example.test", IPAddress.Parse("192.0.2.53"));
        _resolver = new SwitchableResolver(dns);
    }

    private DomainNameServerCheck Check() =>
        new(
            _hostDomain,
            _resolver,
            ValidationTargets.Policy(_options),
            new AdminConditionTrackers(new AdminEventFloodControl(_sink, _clock, NullLogger<AdminEventFloodControl>.Instance), _clock),
            new CorrelationContext(NullLogger<CorrelationContext>.Instance),
            _clock,
            _logger);

    [Fact]
    public async Task Query_Targets_that_exclude_every_name_server_address_raise_6391_naming_the_domain_the_servers_and_the_addresses()
    {
        _options.DeniedQueryTargets = ["10.0.0.0/24", "fd00::/64"];
        using DomainNameServerCheck check = Check();

        await check.CheckAsync(TestContext.Current.CancellationToken);

        AdminEvent raised = Assert.Single(_sink.Written);
        Assert.Equal(6391, raised.Id);
        Assert.Equal(AdminEventLevel.Warning, raised.Level);
        Assert.Equal("QueryTargetsExcludeDomainNameServers/corp.contoso.test", raised.Condition);
        Assert.Equal(DomainNameServerCheck.ConditionOf(Domain), raised.Condition);
        Assert.Equal(Domain, raised.Field(AdminFieldNames.DomainName));
        Assert.Equal("dc1.corp.contoso.test dc2.corp.contoso.test", raised.Field(AdminFieldNames.NameServers));
        Assert.Equal("10.0.0.10 fd00::10 10.0.0.11", raised.Field(AdminFieldNames.Addresses));
        Assert.Equal("2026-12-05T09:00:00Z", raised.Field(AdminFieldNames.Since));
        Assert.NotEqual(CorrelationContext.None, raised.Field(AdminFieldNames.CorrelationId));
        Assert.Contains(
            (LogLevel.Warning,
                "Every address of the name servers of the domain corp.contoso.test is excluded as a Query Target (10.0.0.10 fd00::10 10.0.0.11), " +
                "so dns-01 fails for every zone they serve. Admin Event 6391 says what to change."),
            _logger.Entries);
    }

    [Fact]
    public async Task Records_of_another_type_in_an_answer_are_not_read_as_name_servers_or_addresses()
    {
        _resolver.AlsoAnswered = new DnsRecord(Domain, DnsRecordType.Cname, "alias.contoso.test");
        _options.DeniedQueryTargets = ["10.0.0.0/24", "fd00::/64"];
        using DomainNameServerCheck check = Check();

        await check.CheckAsync(TestContext.Current.CancellationToken);

        Assert.Equal("dc1.corp.contoso.test dc2.corp.contoso.test", Assert.Single(_sink.Written).Field(AdminFieldNames.NameServers));
    }

    [Fact]
    public async Task A_permit_list_that_leaves_out_every_name_server_raises_6391_too()
    {
        _options.PermittedQueryTargets = ["192.0.2.0/24"];
        using DomainNameServerCheck check = Check();

        await check.CheckAsync(TestContext.Current.CancellationToken);

        Assert.Equal(6391, Assert.Single(_sink.Written).Id);
    }

    [Theory]
    [InlineData(null, null)]
    [InlineData(new[] { "10.0.0.10/32" }, null)]
    [InlineData(null, new[] { "fd00::/64" })]
    public async Task Query_Targets_that_leave_any_name_server_address_reachable_raise_nothing(string[]? denied, string[]? permitted)
    {
        // Validation asks the name servers it may ask, so one left is enough for dns-01 to work.
        _options.DeniedQueryTargets = denied;
        _options.PermittedQueryTargets = permitted;
        using DomainNameServerCheck check = Check();

        await check.CheckAsync(TestContext.Current.CancellationToken);

        Assert.Empty(_sink.Written);
    }

    [Fact]
    public async Task A_check_after_the_ranges_changed_clears_the_condition_with_6392()
    {
        _options.DeniedQueryTargets = ["10.0.0.0/8", "fd00::/8"];
        using DomainNameServerCheck check = Check();
        await check.CheckAsync(TestContext.Current.CancellationToken);
        _clock.Advance(TimeSpan.FromMinutes(5));

        _options.DeniedQueryTargets = ["10.0.0.10/32"];
        await check.CheckAsync(TestContext.Current.CancellationToken);

        Assert.Equal([6391, 6392], _sink.Written.Select(written => written.Id));
        AdminEvent cleared = _sink.Written[1];
        Assert.Equal(AdminEventLevel.Information, cleared.Level);
        Assert.Equal(_sink.Written[0].Condition, cleared.Condition);
        Assert.Equal(Domain, cleared.Field(AdminFieldNames.DomainName));
        Assert.Equal("2026-12-05T09:00:00Z", cleared.Field(AdminFieldNames.Since));
    }

    [Fact]
    public async Task The_condition_still_present_at_the_next_check_keeps_its_beginning_and_is_not_written_again()
    {
        _options.DeniedQueryTargets = ["10.0.0.0/8", "fd00::/8"];
        using DomainNameServerCheck check = Check();
        await check.CheckAsync(TestContext.Current.CancellationToken);
        _clock.Advance(TimeSpan.FromMinutes(5));

        await check.CheckAsync(TestContext.Current.CancellationToken);

        Assert.Single(_sink.Written);
    }

    [Fact]
    public async Task A_host_in_no_domain_raises_nothing_and_clears_what_its_domain_raised()
    {
        _options.DeniedQueryTargets = ["10.0.0.0/8", "fd00::/8"];
        using DomainNameServerCheck check = Check();
        await check.CheckAsync(TestContext.Current.CancellationToken);

        _hostDomain.DomainName = null;
        await check.CheckAsync(TestContext.Current.CancellationToken);

        Assert.Equal([6391, 6392], _sink.Written.Select(written => written.Id));
    }

    [Fact]
    public async Task A_domain_without_name_server_records_is_not_judged_and_what_was_found_stands()
    {
        _options.DeniedQueryTargets = ["10.0.0.0/8", "fd00::/8"];
        using DomainNameServerCheck check = Check();
        await check.CheckAsync(TestContext.Current.CancellationToken);

        _hostDomain.DomainName = "elsewhere.test";
        await check.CheckAsync(TestContext.Current.CancellationToken);

        Assert.Single(_sink.Written);
        Assert.Contains(
            (LogLevel.Information, "The domain elsewhere.test has no name server records, so its name servers could not be checked against the Query Targets."),
            _logger.Entries);
        Assert.All(_logger.Exceptions, exception => Assert.Null(exception));
    }

    [Fact]
    public async Task Name_servers_without_addresses_are_not_judged()
    {
        _resolver.Inner = new StubResolver().WithRecord(null, new DnsRecord(Domain, DnsRecordType.Ns, "dc9.corp.contoso.test"));
        _options.DeniedQueryTargets = ["0.0.0.0/0"];
        using DomainNameServerCheck check = Check();

        await check.CheckAsync(TestContext.Current.CancellationToken);

        Assert.Empty(_sink.Written);
        Assert.Contains(
            (LogLevel.Information, "The name servers of the domain corp.contoso.test have no addresses, so they could not be checked against the Query Targets."),
            _logger.Entries);
        Assert.All(_logger.Exceptions, exception => Assert.Null(exception));
    }

    [Fact]
    public async Task Resolvers_that_do_not_answer_leave_the_condition_as_it_stands_and_say_so_at_Warning()
    {
        _options.DeniedQueryTargets = ["10.0.0.0/8", "fd00::/8"];
        using DomainNameServerCheck check = Check();
        await check.CheckAsync(TestContext.Current.CancellationToken);

        _options.DeniedQueryTargets = null;
        _resolver.Failure = new DnsQueryException(DnsQueryFailure.TimedOut, "The resolvers did not answer.");
        await check.CheckAsync(TestContext.Current.CancellationToken);

        Assert.Single(_sink.Written);
        Assert.Contains(
            (LogLevel.Warning, "The name servers of the host's domain could not be checked against the Query Targets; the last check's finding stands."),
            _logger.Entries);
        Assert.IsType<DnsQueryException>(_logger.Exceptions[^1]);
    }

    [Fact]
    public async Task A_check_cancelled_because_the_ACME_Server_stops_ends_quietly_and_lets_the_next_one_run()
    {
        using CancellationTokenSource stopping = new();
        _resolver.OnQuery = stopping.Cancel;
        _resolver.Failure = new OperationCanceledException(stopping.Token);
        using DomainNameServerCheck check = Check();

        await check.CheckAsync(stopping.Token);

        Assert.Empty(_logger.Entries);

        _resolver.OnQuery = null;
        _resolver.Failure = null;
        _options.DeniedQueryTargets = ["10.0.0.0/8", "fd00::/8"];
        await check.CheckAsync(TestContext.Current.CancellationToken);

        Assert.Single(_sink.Written);
    }

    // The background work unit that repeats the check.

    [Fact]
    public async Task The_work_unit_runs_a_check_when_none_has_finished_yet()
    {
        _options.DeniedQueryTargets = ["10.0.0.0/8", "fd00::/8"];
        using DomainNameServerCheck check = Check();
        DomainNameServerCheckWorkUnit unit = new(check, _clock);

        Assert.Equal(BackgroundWorkUnitRun.Ran, await unit.RunAsync(TestContext.Current.CancellationToken));

        Assert.Equal(6391, Assert.Single(_sink.Written).Id);
        Assert.Equal("Domain name server check", unit.Name);
    }

    [Fact]
    public async Task A_lookup_that_failed_at_start_is_retried_after_the_retry_interval_and_then_raises_6391()
    {
        _options.DeniedQueryTargets = ["10.0.0.0/8", "fd00::/8"];
        _resolver.Failure = new DnsQueryException(DnsQueryFailure.TimedOut, "The resolvers did not answer.");
        using DomainNameServerCheck check = Check();
        DomainNameServerCheckWorkUnit unit = new(check, _clock);
        await check.CheckAsync(TestContext.Current.CancellationToken);
        _resolver.Failure = null;

        _clock.Advance(DomainNameServerCheckWorkUnit.RetryInterval - TimeSpan.FromSeconds(1));
        Assert.Equal(BackgroundWorkUnitRun.NotDue, await unit.RunAsync(TestContext.Current.CancellationToken));
        Assert.Empty(_sink.Written);

        _clock.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal(BackgroundWorkUnitRun.Ran, await unit.RunAsync(TestContext.Current.CancellationToken));

        Assert.Equal(6391, Assert.Single(_sink.Written).Id);
    }

    [Fact]
    public async Task Name_servers_that_could_not_be_resolved_are_retried_after_the_retry_interval_too()
    {
        _hostDomain.DomainName = "elsewhere.test";
        using DomainNameServerCheck check = Check();
        DomainNameServerCheckWorkUnit unit = new(check, _clock);
        await check.CheckAsync(TestContext.Current.CancellationToken);

        _clock.Advance(DomainNameServerCheckWorkUnit.RetryInterval);

        Assert.Equal(BackgroundWorkUnitRun.Ran, await unit.RunAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_host_in_no_domain_is_a_finding_checked_again_after_the_interval_not_the_retry_interval()
    {
        _hostDomain.DomainName = null;
        using DomainNameServerCheck check = Check();
        DomainNameServerCheckWorkUnit unit = new(check, _clock);
        await check.CheckAsync(TestContext.Current.CancellationToken);

        _clock.Advance(DomainNameServerCheckWorkUnit.RetryInterval);
        Assert.Equal(BackgroundWorkUnitRun.NotDue, await unit.RunAsync(TestContext.Current.CancellationToken));

        _clock.Advance(DomainNameServerCheckWorkUnit.Interval - DomainNameServerCheckWorkUnit.RetryInterval);
        Assert.Equal(BackgroundWorkUnitRun.Ran, await unit.RunAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_clock_set_back_behind_the_last_check_checks_at_once()
    {
        _options.DeniedQueryTargets = ["10.0.0.0/24", "fd00::/64"];
        using DomainNameServerCheck check = Check();
        DomainNameServerCheckWorkUnit unit = new(check, _clock);
        await check.CheckAsync(TestContext.Current.CancellationToken);
        _resolver.Inner = new StubResolver().WithZone(Domain, "dc1.corp.contoso.test", IPAddress.Parse("10.1.0.10"));

        // The clock is set back a day, by a snapshot restore or by hand: the check runs at once
        // rather than once the clock has caught up with the last one.
        _clock.AdjustTime(_clock.GetUtcNow().AddDays(-1));
        Assert.Equal(BackgroundWorkUnitRun.Ran, await unit.RunAsync(TestContext.Current.CancellationToken));

        Assert.Equal([6391, 6392], _sink.Written.Select(written => written.Id));
    }

    [Fact]
    public async Task A_name_server_that_moved_to_an_address_still_a_Query_Target_is_re_evaluated_at_the_next_interval_and_clears_6391()
    {
        _options.DeniedQueryTargets = ["10.0.0.0/24", "fd00::/64"];
        using DomainNameServerCheck check = Check();
        DomainNameServerCheckWorkUnit unit = new(check, _clock);
        await check.CheckAsync(TestContext.Current.CancellationToken);
        _resolver.Inner = new StubResolver().WithZone(Domain, "dc1.corp.contoso.test", IPAddress.Parse("10.1.0.10"));

        _clock.Advance(DomainNameServerCheckWorkUnit.Interval - TimeSpan.FromSeconds(1));
        Assert.Equal(BackgroundWorkUnitRun.NotDue, await unit.RunAsync(TestContext.Current.CancellationToken));

        _clock.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal(BackgroundWorkUnitRun.Ran, await unit.RunAsync(TestContext.Current.CancellationToken));

        Assert.Equal([6391, 6392], _sink.Written.Select(written => written.Id));
    }

    [Fact]
    public async Task An_active_6391_is_written_again_after_24_hours_by_the_checks_the_work_unit_repeats()
    {
        _options.DeniedQueryTargets = ["10.0.0.0/8", "fd00::/8"];
        using DomainNameServerCheck check = Check();
        DomainNameServerCheckWorkUnit unit = new(check, _clock);
        await check.CheckAsync(TestContext.Current.CancellationToken);

        for (int hour = 0; hour < 24; hour++)
        {
            _clock.Advance(DomainNameServerCheckWorkUnit.Interval);
            await unit.RunAsync(TestContext.Current.CancellationToken);
        }

        Assert.Equal([6391, 6391], _sink.Written.Select(written => written.Id));
    }

    [Fact]
    public async Task The_work_unit_sits_out_a_cycle_while_a_check_is_still_running()
    {
        using DomainNameServerCheck check = Check();
        DomainNameServerCheckWorkUnit unit = new(check, _clock);
        BackgroundWorkUnitRun? duringCheck = null;
        _resolver.OnQuery = () => duringCheck ??= unit.RunAsync(TestContext.Current.CancellationToken).GetAwaiter().GetResult();

        await check.CheckAsync(TestContext.Current.CancellationToken);

        Assert.Equal(BackgroundWorkUnitRun.NotDue, duringCheck);
    }

    /// <summary>The host's domain, as a test sets it.</summary>
    private sealed class StubHostDomainName : IHostDomainName
    {
        public string? DomainName { get; set; }
    }

    /// <summary>The host's resolvers, which a test can make fail, or replace, between two checks.</summary>
    private sealed class SwitchableResolver(StubResolver inner) : IDnsResolver
    {
        public StubResolver Inner { get; set; } = inner;

        public Exception? Failure { get; set; }

        public Action? OnQuery { get; set; }

        /// <summary>A record every answer carries besides what was asked for, as an answer with a CNAME in it does.</summary>
        public DnsRecord? AlsoAnswered { get; set; }

        public async Task<DnsAnswer> QueryAsync(string name, DnsRecordType type, CancellationToken cancellationToken)
        {
            OnQuery?.Invoke();

            if (Failure is not null)
            {
                throw Failure;
            }

            DnsAnswer answer = await Inner.QueryAsync(name, type, cancellationToken);

            return AlsoAnswered is null ? answer : answer with { Records = [.. answer.Records, AlsoAnswered] };
        }

        public Task<DnsAnswer> QueryServerAsync(IPAddress server, string name, DnsRecordType type, CancellationToken cancellationToken) =>
            throw new NotSupportedException("The check asks the host's resolvers only.");
    }
}
