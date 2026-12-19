using System.Net;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// The egress aggregator on a fake clock (ADR 0009): each condition raised at its threshold, not
/// raised below it, and cleared; a single Account succeeding against its own host while others
/// time out does not mask an outage, because the condition is a share and not "no success".
/// </summary>
public sealed class ValidationEgressMonitorTests
{
    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(2026, 12, 5, 9, 0, 0, TimeSpan.Zero));
    private readonly FakeAdminEventSink _sink = new();
    private readonly RecordingLogger<ValidationEgressMonitor> _logger = new();
    private readonly ValidationEgressMonitor _monitor;
    private int _attempts;

    public ValidationEgressMonitorTests()
    {
        _monitor = new ValidationEgressMonitor(new AdminConditionTrackers(new AdminEventFloodControl(_sink, _clock, NullLogger<AdminEventFloodControl>.Instance), _clock), _clock, _logger);
    }

    private static ChallengeValidationOutcome Connection(ValidationAttemptClass attemptClass, string address, ValidationAttemptClass? earlier = null) =>
        (attemptClass is ValidationAttemptClass.Success
            ? ChallengeValidationOutcome.Success
            : ChallengeValidationOutcome.Failure(AcmeProblemTypes.Connection, "detail")) with
        {
            Class = attemptClass,
            Address = IPAddress.Parse(address),
            EarlierAddressFailure = earlier,
        };

    private static ChallengeValidationOutcome Query(ValidationAttemptClass attemptClass, string zone) =>
        (attemptClass is ValidationAttemptClass.Success
            ? ChallengeValidationOutcome.Success
            : ChallengeValidationOutcome.Failure(AcmeProblemTypes.Dns, "detail")) with
        {
            Class = attemptClass,
            Zone = zone,
        };

    /// <summary>Counts an attempt of the Account, for an Identifier named after it unless one is given.</summary>
    private void Record(string account, ChallengeValidationOutcome outcome, string? identifier = null)
    {
        _attempts++;
        _monitor.Record(new ValidationAttemptRecord(
            $"challenge-{_attempts}",
            "http-01",
            account,
            $"authz-{account}-{_attempts}",
            identifier ?? $"host{_attempts}.{account}.example.test",
            outcome,
            $"correlation-{_attempts}"));
    }

    /// <summary>Three Accounts, each timing out against a network of its own: the firewall dropping everything.</summary>
    private void TimeOutForThreeAccountsOnThreeNetworks()
    {
        Record("a", Connection(ValidationAttemptClass.ConnectTimeout, "192.0.2.10"));
        Record("b", Connection(ValidationAttemptClass.HostUnreachable, "198.51.100.10"));
        Record("c", Connection(ValidationAttemptClass.ConnectTimeout, "203.0.113.10"));
    }

    // 6440

    [Fact]
    public void Connections_unanswered_or_refused_for_three_Accounts_to_three_networks_with_none_connected_raise_6440()
    {
        DateTimeOffset first = _clock.GetUtcNow();
        Record("a", Connection(ValidationAttemptClass.ConnectTimeout, "192.0.2.10"));
        _clock.Advance(TimeSpan.FromMinutes(1));
        Record("b", Connection(ValidationAttemptClass.HostUnreachable, "198.51.100.10"));
        Record("b", Connection(ValidationAttemptClass.Refused, "198.51.100.11"));
        Assert.Empty(_sink.Written);

        Record("c", Connection(ValidationAttemptClass.NetworkUnreachable, "203.0.113.10"));

        AdminEvent raised = Assert.Single(_sink.Written);
        Assert.Equal(6440, raised.Id);
        Assert.Equal("ValidationConnectionsFailing", raised.Name);
        Assert.Equal(AdminEventLevel.Warning, raised.Level);
        Assert.Equal(ValidationEgressMonitor.ConnectionsCondition, raised.Condition);
        Assert.Equal("4", raised.Field(AdminFieldNames.ConnectionAttempts));
        Assert.Equal("0", raised.Field(AdminFieldNames.ConnectedAttempts));
        Assert.Equal("4", raised.Field(AdminFieldNames.FailedAttempts));
        Assert.Equal("3", raised.Field(AdminFieldNames.Accounts));
        Assert.Equal("3", raised.Field(AdminFieldNames.Networks));
        Assert.Equal("connect-timeout=1 network-unreachable=1 host-unreachable=1 refused=1", raised.Field(AdminFieldNames.FailureClasses));
        Assert.Equal("authz-c-4 authz-b-3 authz-a-1", raised.Field(AdminFieldNames.SampleIds));
        Assert.Equal(AuditTimestamp(first), raised.Field(AdminFieldNames.Since));
        Assert.Equal("correlation-4", raised.Field(AdminFieldNames.CorrelationId));
    }

    [Fact]
    public void One_Account_succeeding_against_its_own_host_does_not_mask_the_others_timing_out()
    {
        // The condition is a share, not "no success": an attacker connecting to their own host,
        // or one client whose host is on this side of the firewall, must not hide an outage.
        Record("attacker", Connection(ValidationAttemptClass.Success, "192.0.2.200"));

        foreach (int round in Enumerable.Range(0, 4))
        {
            Record("a", Connection(ValidationAttemptClass.ConnectTimeout, $"192.0.2.{round}"));
            Record("b", Connection(ValidationAttemptClass.ConnectTimeout, $"198.51.100.{round}"));
            Record("c", Connection(ValidationAttemptClass.ConnectTimeout, $"203.0.113.{round}"));
        }

        AdminEvent raised = Assert.Single(_sink.Of(AdminEvents.ValidationConnectionsFailing));
        Assert.Equal("1", raised.Field(AdminFieldNames.ConnectedAttempts));
    }

    [Fact]
    public void Two_Accounts_are_not_enough_however_many_networks_they_fail_to()
    {
        foreach (int network in Enumerable.Range(1, 5))
        {
            Record(network % 2 is 0 ? "a" : "b", Connection(ValidationAttemptClass.ConnectTimeout, $"10.{network}.0.1"));
        }

        Assert.Empty(_sink.Written);
    }

    [Fact]
    public void Two_networks_are_not_enough_however_many_Accounts_fail_to_them()
    {
        // A /24 is one network, an IPv6 /48 another; three Accounts on two networks are likely
        // one hosting provider's trouble, not this host's.
        Record("a", Connection(ValidationAttemptClass.ConnectTimeout, "192.0.2.10"));
        Record("b", Connection(ValidationAttemptClass.ConnectTimeout, "192.0.2.200"));
        Record("c", Connection(ValidationAttemptClass.ConnectTimeout, "2001:db8:1:ffff::1"));
        Record("d", Connection(ValidationAttemptClass.ConnectTimeout, "2001:db8:1:2::1"));

        Assert.Empty(_sink.Written);
    }

    [Fact]
    public void A_tenth_of_the_attempts_connecting_is_enough_to_keep_6440_down()
    {
        Record("ok", Connection(ValidationAttemptClass.HttpAnswer, "192.0.2.200"));

        foreach (int round in Enumerable.Range(0, 3))
        {
            Record("a", Connection(ValidationAttemptClass.ConnectTimeout, $"192.0.{round}.1"));
            Record("b", Connection(ValidationAttemptClass.ConnectTimeout, $"198.51.{round}.1"));
            Record("c", Connection(ValidationAttemptClass.ConnectTimeout, $"203.0.{round}.1"));
        }

        Assert.Empty(_sink.Written);
    }

    [Fact]
    public void Refusals_for_three_Accounts_to_three_networks_raise_6440()
    {
        // A firewall that rejects instead of dropping answers every connection with a refusal.
        Record("a", Connection(ValidationAttemptClass.Refused, "192.0.2.10"));
        Record("b", Connection(ValidationAttemptClass.Refused, "198.51.100.10"));
        Assert.Empty(_sink.Written);

        Record("c", Connection(ValidationAttemptClass.Refused, "203.0.113.10"));

        AdminEvent raised = Assert.Single(_sink.Of(AdminEvents.ValidationConnectionsFailing));
        Assert.Equal("3", raised.Field(AdminFieldNames.FailedAttempts));
        Assert.Equal("refused=3", raised.Field(AdminFieldNames.FailureClasses));
    }

    [Fact]
    public void One_Accounts_refusals_do_not_raise_6440_however_many_networks_they_go_to()
    {
        // A refusal on its own is a client's web server that is not listening.
        foreach (int network in Enumerable.Range(1, 5))
        {
            Record("a", Connection(ValidationAttemptClass.Refused, $"10.{network}.0.1"));
        }

        Assert.Empty(_sink.Written);
    }

    [Fact]
    public void One_Account_succeeding_against_its_own_host_does_not_mask_the_others_being_refused()
    {
        Record("attacker", Connection(ValidationAttemptClass.Success, "192.0.2.200"));

        foreach (int round in Enumerable.Range(0, 4))
        {
            Record("a", Connection(ValidationAttemptClass.Refused, $"192.0.2.{round}"));
            Record("b", Connection(ValidationAttemptClass.Refused, $"198.51.100.{round}"));
            Record("c", Connection(ValidationAttemptClass.Refused, $"203.0.113.{round}"));
        }

        AdminEvent raised = Assert.Single(_sink.Of(AdminEvents.ValidationConnectionsFailing));
        Assert.Equal("1", raised.Field(AdminFieldNames.ConnectedAttempts));
        Assert.Equal("refused=10", raised.Field(AdminFieldNames.FailureClasses));
    }

    [Fact]
    public void Failures_older_than_the_window_are_no_longer_counted()
    {
        Assert.Equal(TimeSpan.FromMinutes(15), ValidationEgressMonitor.Window);

        Record("a", Connection(ValidationAttemptClass.ConnectTimeout, "192.0.2.10"));
        Record("b", Connection(ValidationAttemptClass.ConnectTimeout, "198.51.100.10"));
        _clock.Advance(ValidationEgressMonitor.Window);
        Record("c", Connection(ValidationAttemptClass.ConnectTimeout, "203.0.113.10"));

        Assert.Empty(_sink.Written);
    }

    [Fact]
    public void An_attempt_that_reached_no_target_is_not_counted()
    {
        Record("a", Connection(ValidationAttemptClass.ConnectTimeout, "192.0.2.10"));
        Record("b", Connection(ValidationAttemptClass.ConnectTimeout, "198.51.100.10"));
        Record("c", ChallengeValidationOutcome.Failure(AcmeProblemTypes.Connection, "does not resolve"));

        Assert.Empty(_sink.Written);
    }

    [Fact]
    public void An_attempt_that_reached_no_target_measures_nothing_though_the_window_slid_since_the_last_measure()
    {
        // Raised by ten failures, held by a success too few to clear it; once the failures leave
        // the window, the success alone would clear it, but only an attempt of its kind measures.
        TimeOutForThreeAccountsOnThreeNetworks();
        TimeOutForThreeAccountsOnThreeNetworks();
        TimeOutForThreeAccountsOnThreeNetworks();
        Record("a", Connection(ValidationAttemptClass.ConnectTimeout, "192.0.2.11"));
        _clock.Advance(TimeSpan.FromMinutes(1));
        Record("d", Connection(ValidationAttemptClass.Success, "192.0.2.50"));
        _clock.Advance(ValidationEgressMonitor.Window - TimeSpan.FromMinutes(1));

        Record("e", ChallengeValidationOutcome.Failure(AcmeProblemTypes.Connection, "does not resolve"));

        Assert.Equal([6440], _sink.Written.Select(adminEvent => adminEvent.Id));

        Record("f", Connection(ValidationAttemptClass.Success, "192.0.2.51"));

        Assert.Equal([6440, 6441], _sink.Written.Select(adminEvent => adminEvent.Id));
        Assert.Equal(ValidationEgressMonitor.Resolutions.Recovered, _sink.Written[^1].Field(AdminFieldNames.Resolution));
    }

    [Fact]
    public void A_failure_without_an_address_counts_for_its_Account_but_names_no_network()
    {
        Record("a", Connection(ValidationAttemptClass.ConnectTimeout, "192.0.2.10"));
        Record("b", Connection(ValidationAttemptClass.ConnectTimeout, "198.51.100.10"));
        Record("c", Connection(ValidationAttemptClass.ConnectTimeout, "198.51.100.10") with { Address = null });

        Assert.Empty(_sink.Written);

        // A third network raises the condition, and c is the third Account: without it there are two.
        Record("a", Connection(ValidationAttemptClass.ConnectTimeout, "203.0.113.10"));

        AdminEvent raised = Assert.Single(_sink.Written);
        Assert.Equal(6440, raised.Id);
        Assert.Equal("3", raised.Field(AdminFieldNames.Accounts));
        Assert.Equal("3", raised.Field(AdminFieldNames.Networks));
        Assert.Equal("4", raised.Field(AdminFieldNames.FailedAttempts));
    }

    [Fact]
    public void Connections_made_again_clear_6440_once_a_tenth_connect()
    {
        DateTimeOffset since = _clock.GetUtcNow();
        TimeOutForThreeAccountsOnThreeNetworks();
        TimeOutForThreeAccountsOnThreeNetworks();
        TimeOutForThreeAccountsOnThreeNetworks();
        Record("a", Connection(ValidationAttemptClass.ConnectTimeout, "192.0.2.11"));
        Assert.Single(_sink.Written);

        // Still active: further failures, and a lone success below the share (1 of 11), change nothing.
        Record("d", Connection(ValidationAttemptClass.Success, "192.0.2.50"));
        Assert.Single(_sink.Written);

        _clock.Advance(TimeSpan.FromMinutes(1));
        Record("e", Connection(ValidationAttemptClass.Tls, "192.0.2.51"));

        AdminEvent cleared = _sink.Written[^1];
        Assert.Equal(6441, cleared.Id);
        Assert.Equal("ValidationConnectionsRestored", cleared.Name);
        Assert.Equal(AdminEventLevel.Information, cleared.Level);
        Assert.Equal(ValidationEgressMonitor.ConnectionsCondition, cleared.Condition);
        Assert.Equal("12", cleared.Field(AdminFieldNames.ConnectionAttempts));
        Assert.Equal("2", cleared.Field(AdminFieldNames.ConnectedAttempts));
        Assert.Equal(AuditTimestamp(since), cleared.Field(AdminFieldNames.Since));
        Assert.Equal(string.Empty, cleared.Field(AdminFieldNames.SampleIds));
        Assert.Equal("correlation-12", cleared.Field(AdminFieldNames.CorrelationId));

        // A success after the clear has nothing left to clear.
        Record("f", Connection(ValidationAttemptClass.Success, "192.0.2.52"));
        Assert.Equal(2, _sink.Written.Count);
    }

    [Fact]
    public void A_condition_raised_again_after_it_cleared_says_since_when_it_began_this_time()
    {
        TimeOutForThreeAccountsOnThreeNetworks();
        Record("d", Connection(ValidationAttemptClass.Success, "192.0.2.50"));
        Assert.Equal([6440, 6441], _sink.Written.Select(adminEvent => adminEvent.Id));

        _clock.Advance(ValidationEgressMonitor.Window);
        DateTimeOffset again = _clock.GetUtcNow();
        TimeOutForThreeAccountsOnThreeNetworks();

        AdminEvent raised = _sink.Written[^1];
        Assert.Equal(6440, raised.Id);
        Assert.Equal(AuditTimestamp(again), raised.Field(AdminFieldNames.Since));
    }

    [Fact]
    public void A_raised_6440_stays_raised_while_attempts_stay_scarce_from_fewer_than_three_Accounts()
    {
        DateTimeOffset since = _clock.GetUtcNow();
        TimeOutForThreeAccountsOnThreeNetworks();
        _clock.Advance(ValidationEgressMonitor.Window);

        // Below the threshold that raises it, but no connection is made: nothing has cleared.
        Record("a", Connection(ValidationAttemptClass.ConnectTimeout, "192.0.2.10"));
        Record("a", Connection(ValidationAttemptClass.ConnectTimeout, "198.51.100.10"));
        Record("a", Connection(ValidationAttemptClass.ConnectTimeout, "203.0.113.10"));
        Assert.Equal([6440], _sink.Written.Select(adminEvent => adminEvent.Id));

        Record("b", Connection(ValidationAttemptClass.Success, "192.0.2.50"));
        AdminEvent cleared = _sink.Written[^1];
        Assert.Equal(6441, cleared.Id);
        Assert.Equal(AuditTimestamp(since), cleared.Field(AdminFieldNames.Since));
    }

    [Fact]
    public void A_raised_6440_stays_raised_while_attempts_stay_scarce_from_fewer_than_three_networks()
    {
        DateTimeOffset since = _clock.GetUtcNow();
        TimeOutForThreeAccountsOnThreeNetworks();
        _clock.Advance(ValidationEgressMonitor.Window);

        Record("a", Connection(ValidationAttemptClass.ConnectTimeout, "192.0.2.10"));
        Record("b", Connection(ValidationAttemptClass.ConnectTimeout, "192.0.2.11"));
        Record("c", Connection(ValidationAttemptClass.ConnectTimeout, "192.0.2.12"));
        Assert.Equal([6440], _sink.Written.Select(adminEvent => adminEvent.Id));

        Record("d", Connection(ValidationAttemptClass.Success, "192.0.2.50"));
        AdminEvent cleared = _sink.Written[^1];
        Assert.Equal(6441, cleared.Id);
        Assert.Equal(AuditTimestamp(since), cleared.Field(AdminFieldNames.Since));
    }

    [Fact]
    public void A_raised_6442_stays_raised_while_queries_stay_unanswered_from_fewer_than_three_Accounts()
    {
        DateTimeOffset since = _clock.GetUtcNow();
        Record("a", Query(ValidationAttemptClass.DnsNoAnswer, "example.test"));
        Record("b", Query(ValidationAttemptClass.DnsNoAnswer, "example.org"));
        Record("c", Query(ValidationAttemptClass.DnsNoAnswer, "example.net"));
        _clock.Advance(ValidationEgressMonitor.Window);

        Record("a", Query(ValidationAttemptClass.DnsNoAnswer, "example.test"));
        Record("a", Query(ValidationAttemptClass.DnsNoAnswer, "example.org"));
        Record("a", Query(ValidationAttemptClass.DnsNoAnswer, "example.net"));
        Assert.Equal([6442], _sink.Written.Select(adminEvent => adminEvent.Id));

        Record("b", Query(ValidationAttemptClass.DnsAnswer, "example.com"));
        AdminEvent cleared = _sink.Written[^1];
        Assert.Equal(6443, cleared.Id);
        Assert.Equal(AuditTimestamp(since), cleared.Field(AdminFieldNames.Since));
    }

    [Fact]
    public void A_raised_6442_stays_raised_while_queries_stay_unanswered_in_fewer_than_three_zones()
    {
        DateTimeOffset since = _clock.GetUtcNow();
        Record("a", Query(ValidationAttemptClass.DnsNoAnswer, "example.test"));
        Record("b", Query(ValidationAttemptClass.DnsNoAnswer, "example.org"));
        Record("c", Query(ValidationAttemptClass.DnsNoAnswer, "example.net"));
        _clock.Advance(ValidationEgressMonitor.Window);

        Record("a", Query(ValidationAttemptClass.DnsNoAnswer, "example.test"));
        Record("b", Query(ValidationAttemptClass.DnsNoAnswer, "example.test"));
        Record("c", Query(ValidationAttemptClass.DnsNoAnswer, "example.test"));
        Assert.Equal([6442], _sink.Written.Select(adminEvent => adminEvent.Id));

        Record("d", Query(ValidationAttemptClass.DnsAnswer, "example.com"));
        AdminEvent cleared = _sink.Written[^1];
        Assert.Equal(6443, cleared.Id);
        Assert.Equal(AuditTimestamp(since), cleared.Field(AdminFieldNames.Since));
    }

    // 6442

    [Fact]
    public void Queries_unanswered_for_three_Accounts_in_three_zones_raise_6442_and_answers_clear_it()
    {
        Record("a", Query(ValidationAttemptClass.DnsNoAnswer, "example.test"));
        Record("b", Query(ValidationAttemptClass.DnsNoAnswer, "example.org"));
        Assert.Empty(_sink.Written);

        Record("c", Query(ValidationAttemptClass.DnsNoAnswer, "example.net"));

        AdminEvent raised = Assert.Single(_sink.Written);
        Assert.Equal(6442, raised.Id);
        Assert.Equal("ValidationDnsQueriesFailing", raised.Name);
        Assert.Equal(ValidationEgressMonitor.DnsQueriesCondition, raised.Condition);
        Assert.Equal("3", raised.Field(AdminFieldNames.QueryAttempts));
        Assert.Equal("0", raised.Field(AdminFieldNames.AnsweredAttempts));
        Assert.Equal("3", raised.Field(AdminFieldNames.UnansweredAttempts));
        Assert.Equal("3", raised.Field(AdminFieldNames.Accounts));
        Assert.Equal("3", raised.Field(AdminFieldNames.Zones));
        Assert.Equal("dns-no-answer=3", raised.Field(AdminFieldNames.FailureClasses));

        // Connections are another condition: a success there clears nothing here.
        Record("d", Connection(ValidationAttemptClass.Success, "192.0.2.50"));
        Assert.Single(_sink.Written);

        // Still active: a further failure writes nothing more.
        Record("a", Query(ValidationAttemptClass.DnsNoAnswer, "example.com"));
        Assert.Single(_sink.Written);

        Record("d", Query(ValidationAttemptClass.DnsAnswer, "example.com"));

        AdminEvent cleared = _sink.Written[^1];
        Assert.Equal(6443, cleared.Id);
        Assert.Equal("ValidationDnsQueriesRestored", cleared.Name);
        Assert.Equal(ValidationEgressMonitor.DnsQueriesCondition, cleared.Condition);
        Assert.Equal("5", cleared.Field(AdminFieldNames.QueryAttempts));
        Assert.Equal("1", cleared.Field(AdminFieldNames.AnsweredAttempts));
    }

    [Fact]
    public void Queries_unanswered_in_two_zones_or_answered_a_tenth_of_the_time_do_not_raise_6442()
    {
        Record("a", Query(ValidationAttemptClass.DnsNoAnswer, "example.test"));
        Record("b", Query(ValidationAttemptClass.DnsNoAnswer, "EXAMPLE.test"));
        Record("c", Query(ValidationAttemptClass.DnsNoAnswer, "example.org"));
        Assert.Empty(_sink.Written);

        Record("d", Query(ValidationAttemptClass.Success, "example.com"));

        foreach (int zone in Enumerable.Range(0, 6))
        {
            Record("e", Query(ValidationAttemptClass.DnsNoAnswer, $"zone{zone}.example"));
        }

        Assert.Empty(_sink.Written);
    }

    [Fact]
    public void Queries_unanswered_for_two_Accounts_do_not_raise_6442_and_a_refusal_is_no_answer_either()
    {
        Record("a", Query(ValidationAttemptClass.DnsNoAnswer, "example.test"));
        Record("b", Query(ValidationAttemptClass.DnsNoAnswer, "example.org"));
        Record("b", Query(ValidationAttemptClass.DnsNoAnswer, "example.net"));
        Record("c", Query(ValidationAttemptClass.Refused, "example.com"));

        Assert.Empty(_sink.Written);
    }

    // 6444

    [Fact]
    public void IPv6_failing_before_IPv4_connects_for_three_hosts_raises_6444_and_an_IPv6_connection_clears_it()
    {
        Record("a", Connection(ValidationAttemptClass.Success, "192.0.2.10", ValidationAttemptClass.ConnectTimeout), "www.example.test");
        Record("a", Connection(ValidationAttemptClass.HttpAnswer, "192.0.2.10", ValidationAttemptClass.ConnectTimeout), "WWW.example.test");
        Record("b", Connection(ValidationAttemptClass.Tls, "198.51.100.10", ValidationAttemptClass.NetworkUnreachable), "mail.example.test");
        Assert.Empty(_sink.Written);

        Record("a", Connection(ValidationAttemptClass.Success, "203.0.113.10", ValidationAttemptClass.ConnectTimeout), "api.example.test");

        AdminEvent raised = Assert.Single(_sink.Written);
        Assert.Equal(6444, raised.Id);
        Assert.Equal("ValidationIpv6ConnectionsFailing", raised.Name);
        Assert.Equal(ValidationEgressMonitor.Ipv6ConnectionsCondition, raised.Condition);
        Assert.Equal("4", raised.Field(AdminFieldNames.FallbackAttempts));
        Assert.Equal("3", raised.Field(AdminFieldNames.Targets));
        Assert.Equal("2", raised.Field(AdminFieldNames.Accounts));
        Assert.Equal("connect-timeout=3 network-unreachable=1", raised.Field(AdminFieldNames.FailureClasses));

        // An IPv6 attempt that did not connect clears nothing.
        Record("c", Connection(ValidationAttemptClass.ConnectTimeout, "2001:db8::1"));
        Assert.Single(_sink.Written);

        Record("c", Connection(ValidationAttemptClass.Success, "2001:db8::1"));

        AdminEvent cleared = _sink.Written[^1];
        Assert.Equal(6445, cleared.Id);
        Assert.Equal("ValidationIpv6ConnectionsRestored", cleared.Name);
        Assert.Equal(ValidationEgressMonitor.Ipv6ConnectionsCondition, cleared.Condition);
        Assert.Equal("1", cleared.Field(AdminFieldNames.Ipv6Connections));
    }

    [Fact]
    public void Any_IPv6_connection_in_the_window_keeps_6444_down()
    {
        Record("z", Connection(ValidationAttemptClass.HttpAnswer, "2001:db8::1"));

        foreach (string host in new[] { "one", "two", "three" })
        {
            Record("a", Connection(ValidationAttemptClass.Success, "192.0.2.10", ValidationAttemptClass.ConnectTimeout), host);
        }

        Assert.Empty(_sink.Written);
    }

    [Fact]
    public void An_IPv4_connection_without_an_earlier_failure_or_a_failed_one_after_IPv6_is_no_fallback()
    {
        Record("a", Connection(ValidationAttemptClass.Success, "192.0.2.10"), "one");
        Record("a", Connection(ValidationAttemptClass.ConnectTimeout, "192.0.2.10", ValidationAttemptClass.ConnectTimeout), "two");
        Record("a", Connection(ValidationAttemptClass.Success, "192.0.2.10", ValidationAttemptClass.ConnectTimeout), "three");
        Record("a", Connection(ValidationAttemptClass.Success, "192.0.2.10") with { Address = null, EarlierAddressFailure = ValidationAttemptClass.ConnectTimeout }, "four");

        Assert.Empty(_sink.Written);
    }

    [Fact]
    public void A_raised_6444_stays_raised_while_IPv4_falls_back_for_fewer_than_three_hosts_and_none_connects_over_IPv6()
    {
        DateTimeOffset since = _clock.GetUtcNow();

        foreach (string host in new[] { "one", "two", "three" })
        {
            Record("a", Connection(ValidationAttemptClass.Success, "192.0.2.10", ValidationAttemptClass.ConnectTimeout), host);
        }

        _clock.Advance(ValidationEgressMonitor.Window);

        // Below the threshold that raises it, but no connection goes over IPv6: nothing has cleared.
        Record("a", Connection(ValidationAttemptClass.Success, "192.0.2.10", ValidationAttemptClass.ConnectTimeout), "one");
        Assert.Equal([6444], _sink.Written.Select(adminEvent => adminEvent.Id));

        Record("b", Connection(ValidationAttemptClass.Success, "2001:db8::1"));
        AdminEvent cleared = _sink.Written[^1];
        Assert.Equal(6445, cleared.Id);
        Assert.Equal(ValidationEgressMonitor.Resolutions.Recovered, cleared.Field(AdminFieldNames.Resolution));
        Assert.Equal(AuditTimestamp(since), cleared.Field(AdminFieldNames.Since));
    }

    // Clearing: recovered, or nothing measured for a full window.

    [Fact]
    public void Each_condition_cleared_by_attempts_succeeding_again_says_it_recovered()
    {
        TimeOutForThreeAccountsOnThreeNetworks();
        Record("d", Connection(ValidationAttemptClass.Success, "192.0.2.50"));

        Record("a", Query(ValidationAttemptClass.DnsNoAnswer, "example.test"));
        Record("b", Query(ValidationAttemptClass.DnsNoAnswer, "example.org"));
        Record("c", Query(ValidationAttemptClass.DnsNoAnswer, "example.net"));
        Record("d", Query(ValidationAttemptClass.DnsAnswer, "example.com"));

        foreach (string host in new[] { "one", "two", "three" })
        {
            Record("a", Connection(ValidationAttemptClass.Success, "192.0.2.10", ValidationAttemptClass.ConnectTimeout), host);
        }

        Record("e", Connection(ValidationAttemptClass.Success, "2001:db8::1"));

        Assert.Equal([6440, 6441, 6442, 6443, 6444, 6445], _sink.Written.Select(adminEvent => adminEvent.Id));
        Assert.All(
            _sink.Written.Where(adminEvent => adminEvent.Level is AdminEventLevel.Information),
            cleared => Assert.Equal(ValidationEgressMonitor.Resolutions.Recovered, cleared.Field(AdminFieldNames.Resolution)));
    }

    [Fact]
    public void A_full_window_without_a_connection_attempt_clears_6440_as_nothing_measured()
    {
        DateTimeOffset since = _clock.GetUtcNow();
        TimeOutForThreeAccountsOnThreeNetworks();

        _clock.Advance(ValidationEgressMonitor.Window - TimeSpan.FromSeconds(1));
        _monitor.Measure();
        Assert.Equal([6440], _sink.Written.Select(adminEvent => adminEvent.Id));

        _clock.Advance(TimeSpan.FromSeconds(1));
        _monitor.Measure();

        AdminEvent cleared = _sink.Written[^1];
        Assert.Equal(6441, cleared.Id);
        Assert.Equal(ValidationEgressMonitor.ConnectionsCondition, cleared.Condition);
        Assert.Equal(ValidationEgressMonitor.Resolutions.NothingMeasured, cleared.Field(AdminFieldNames.Resolution));
        Assert.Equal("0", cleared.Field(AdminFieldNames.ConnectionAttempts));
        Assert.Equal("0", cleared.Field(AdminFieldNames.ConnectedAttempts));
        Assert.Equal(AuditTimestamp(since), cleared.Field(AdminFieldNames.Since));
        Assert.Equal(CorrelationContext.None, cleared.Field(AdminFieldNames.CorrelationId));

        // Nothing is left to clear.
        _monitor.Measure();
        Assert.Equal(2, _sink.Written.Count);
    }

    [Fact]
    public void A_6440_held_by_one_Account_still_failing_clears_as_nothing_measured_a_window_after_that_Account_stops()
    {
        // The issue's case: the outage raised it, traffic narrowed to one client that keeps
        // failing, too few Accounts to raise it and too few connections to clear it.
        TimeOutForThreeAccountsOnThreeNetworks();
        _clock.Advance(TimeSpan.FromMinutes(5));
        Record("a", Connection(ValidationAttemptClass.ConnectTimeout, "192.0.2.10"));
        _clock.Advance(TimeSpan.FromMinutes(14));
        Record("a", Connection(ValidationAttemptClass.ConnectTimeout, "192.0.2.10"));
        _clock.Advance(ValidationEgressMonitor.Window - TimeSpan.FromSeconds(1));
        _monitor.Measure();
        Assert.Equal([6440], _sink.Written.Select(adminEvent => adminEvent.Id));

        _clock.Advance(TimeSpan.FromSeconds(1));
        _monitor.Measure();

        Assert.Equal([6440, 6441], _sink.Written.Select(adminEvent => adminEvent.Id));
        Assert.Equal(ValidationEgressMonitor.Resolutions.NothingMeasured, _sink.Written[^1].Field(AdminFieldNames.Resolution));
    }

    [Fact]
    public void A_full_window_without_a_query_clears_6442_as_nothing_measured_at_the_next_connection_attempt()
    {
        DateTimeOffset since = _clock.GetUtcNow();
        Record("a", Query(ValidationAttemptClass.DnsNoAnswer, "example.test"));
        Record("b", Query(ValidationAttemptClass.DnsNoAnswer, "example.org"));
        Record("c", Query(ValidationAttemptClass.DnsNoAnswer, "example.net"));

        _clock.Advance(ValidationEgressMonitor.Window);
        Record("d", Connection(ValidationAttemptClass.Success, "192.0.2.50"));

        AdminEvent cleared = _sink.Written[^1];
        Assert.Equal(6443, cleared.Id);
        Assert.Equal(ValidationEgressMonitor.DnsQueriesCondition, cleared.Condition);
        Assert.Equal(ValidationEgressMonitor.Resolutions.NothingMeasured, cleared.Field(AdminFieldNames.Resolution));
        Assert.Equal("0", cleared.Field(AdminFieldNames.QueryAttempts));
        Assert.Equal("0", cleared.Field(AdminFieldNames.AnsweredAttempts));
        Assert.Equal(AuditTimestamp(since), cleared.Field(AdminFieldNames.Since));
        Assert.Equal(CorrelationContext.None, cleared.Field(AdminFieldNames.CorrelationId));
    }

    [Fact]
    public void A_full_window_without_an_attempt_at_IPv6_clears_6444_as_nothing_measured()
    {
        DateTimeOffset since = _clock.GetUtcNow();

        foreach (string host in new[] { "one", "two", "three" })
        {
            Record("a", Connection(ValidationAttemptClass.Success, "192.0.2.10", ValidationAttemptClass.ConnectTimeout), host);
        }

        // An IPv6 address tried and failed is an attempt at IPv6: it keeps the condition measured.
        _clock.Advance(TimeSpan.FromMinutes(10));
        Record("b", Connection(ValidationAttemptClass.ConnectTimeout, "2001:db8::1"));
        _clock.Advance(TimeSpan.FromMinutes(10));
        _monitor.Measure();
        Assert.Equal([6444], _sink.Written.Select(adminEvent => adminEvent.Id));

        // IPv4-only hosts keep being validated, and none tries IPv6.
        _clock.Advance(TimeSpan.FromMinutes(5));
        Record("c", Connection(ValidationAttemptClass.Success, "198.51.100.10"));

        AdminEvent cleared = _sink.Written[^1];
        Assert.Equal(6445, cleared.Id);
        Assert.Equal(ValidationEgressMonitor.Ipv6ConnectionsCondition, cleared.Condition);
        Assert.Equal(ValidationEgressMonitor.Resolutions.NothingMeasured, cleared.Field(AdminFieldNames.Resolution));
        Assert.Equal("0", cleared.Field(AdminFieldNames.Ipv6Connections));
        Assert.Equal(AuditTimestamp(since), cleared.Field(AdminFieldNames.Since));
    }

    [Fact]
    public void Connections_and_queries_that_return_and_still_fail_raise_6440_and_6442_again_as_new_beginnings()
    {
        TimeOutForThreeAccountsOnThreeNetworks();
        Record("a", Query(ValidationAttemptClass.DnsNoAnswer, "example.test"));
        Record("b", Query(ValidationAttemptClass.DnsNoAnswer, "example.org"));
        Record("c", Query(ValidationAttemptClass.DnsNoAnswer, "example.net"));
        _clock.Advance(ValidationEgressMonitor.Window);
        _monitor.Measure();
        Assert.Equal([6440, 6442, 6441, 6443], _sink.Written.Select(adminEvent => adminEvent.Id));

        _clock.Advance(TimeSpan.FromMinutes(1));
        DateTimeOffset again = _clock.GetUtcNow();
        TimeOutForThreeAccountsOnThreeNetworks();
        Record("a", Query(ValidationAttemptClass.DnsNoAnswer, "example.test"));
        Record("b", Query(ValidationAttemptClass.DnsNoAnswer, "example.org"));
        Record("c", Query(ValidationAttemptClass.DnsNoAnswer, "example.net"));

        Assert.Equal([6440, 6442, 6441, 6443, 6440, 6442], _sink.Written.Select(adminEvent => adminEvent.Id));
        Assert.All(_sink.Written.TakeLast(2), raised => Assert.Equal(AuditTimestamp(again), raised.Field(AdminFieldNames.Since)));
    }

    [Fact]
    public void IPv6_that_returns_and_still_fails_raises_6444_again_as_a_new_beginning()
    {
        foreach (string host in new[] { "one", "two", "three" })
        {
            Record("a", Connection(ValidationAttemptClass.Success, "192.0.2.10", ValidationAttemptClass.ConnectTimeout), host);
        }

        _clock.Advance(ValidationEgressMonitor.Window);
        _monitor.Measure();
        Assert.Equal([6444, 6445], _sink.Written.Select(adminEvent => adminEvent.Id));

        DateTimeOffset again = _clock.GetUtcNow();

        foreach (string host in new[] { "one", "two", "three" })
        {
            Record("a", Connection(ValidationAttemptClass.Success, "192.0.2.10", ValidationAttemptClass.ConnectTimeout), host);
        }

        AdminEvent raised = _sink.Written[^1];
        Assert.Equal(6444, raised.Id);
        Assert.Equal(AuditTimestamp(again), raised.Field(AdminFieldNames.Since));
    }

    [Fact]
    public void Measuring_without_any_condition_raised_writes_nothing()
    {
        Record("a", Connection(ValidationAttemptClass.ConnectTimeout, "192.0.2.10"));
        _clock.Advance(ValidationEgressMonitor.Window);
        _monitor.Measure();

        Assert.Empty(_sink.Written);
    }

    // The Diagnostic Log.

    [Fact]
    public void Writes_every_attempt_at_Information_with_its_class_address_fallback_and_zone()
    {
        Record("a", Connection(ValidationAttemptClass.Success, "192.0.2.10", ValidationAttemptClass.ConnectTimeout), "www.example.test");
        Record("b", Query(ValidationAttemptClass.DnsNoAnswer, "example.test"), "mail.example.test");
        Record("c", ChallengeValidationOutcome.Failure(AcmeProblemTypes.Connection, "does not resolve"), "gone.example.test");

        Assert.Equal(
            [
                (LogLevel.Information, "Challenge challenge-1 (http-01) for www.example.test of Account a was attempted and ended as success: " +
                    "address 192.0.2.10, an earlier address failing as connect-timeout, zone -."),
                (LogLevel.Information, "Challenge challenge-2 (http-01) for mail.example.test of Account b was attempted and ended as dns-no-answer: " +
                    "address -, an earlier address failing as -, zone example.test."),
                (LogLevel.Information, "Challenge challenge-3 (http-01) for gone.example.test of Account c was attempted and ended as other: " +
                    "address -, an earlier address failing as -, zone -."),
            ],
            _logger.Entries);
    }

    [Fact]
    public void Writes_nothing_when_Information_is_off_and_still_counts()
    {
        RecordingLogger<ValidationEgressMonitor> quiet = new(enabled: false);
        ValidationEgressMonitor monitor = new(new AdminConditionTrackers(new AdminEventFloodControl(_sink, _clock, NullLogger<AdminEventFloodControl>.Instance), _clock), _clock, quiet);

        foreach (string account in new[] { "a", "b", "c" })
        {
            monitor.Record(new ValidationAttemptRecord(
                "challenge", "http-01", account, "authz-" + account, "www.example.test",
                Connection(ValidationAttemptClass.ConnectTimeout, account switch { "a" => "192.0.2.1", "b" => "198.51.100.1", _ => "203.0.113.1" }),
                "correlation"));
        }

        Assert.Empty(quiet.Entries);
        Assert.Single(_sink.Of(AdminEvents.ValidationConnectionsFailing));
    }

    // The values.

    [Fact]
    public void The_thresholds_are_the_ones_ADR_0009_records()
    {
        Assert.Equal(3, ValidationEgressMonitor.MinimumAccounts);
        Assert.Equal(3, ValidationEgressMonitor.MinimumNetworks);
        Assert.Equal(3, ValidationEgressMonitor.MinimumZones);
        Assert.Equal(3, ValidationEgressMonitor.MinimumFallbackTargets);
        Assert.Equal(10, ValidationEgressMonitor.MaximumSuccessPercentage);
        Assert.Equal(24, ValidationEgressMonitor.Ipv4NetworkPrefixLength);
        Assert.Equal(48, ValidationEgressMonitor.Ipv6NetworkPrefixLength);
    }

    [Theory]
    [InlineData("192.0.2.77", "192.0.2.0/24")]
    [InlineData("::ffff:192.0.2.77", "192.0.2.0/24")]
    [InlineData("2001:db8:1:2:3:4:5:6", "2001:db8:1::/48")]
    [InlineData(null, null)]
    public void A_network_is_an_IPv4_slash_24_or_an_IPv6_slash_48(string? address, string? network)
    {
        Assert.Equal(network, ValidationEgressMonitor.NetworkOf(address is null ? null : IPAddress.Parse(address)));
    }

    [Fact]
    public void Refuses_no_attempt()
    {
        Assert.Throws<ArgumentNullException>(() => _monitor.Record(null!));
    }

    private static string AuditTimestamp(DateTimeOffset moment) => AuditEvents.Timestamp(moment.UtcDateTime);
}
