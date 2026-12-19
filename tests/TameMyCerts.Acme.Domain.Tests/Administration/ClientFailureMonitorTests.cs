using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Tests.Fakes;

namespace TameMyCerts.Acme.Domain.Tests.Administration;

/// <summary>
/// A client that keeps failing is a condition once its failures in a row of the same Account and
/// Identifier or Certificate Template reach the threshold in force, cleared by the pair's next
/// success, with no more than ten written singly per Account (ADR 0009, ADR 0125). These tests pin a
/// threshold of 3, so that a count below it can be seen, unless a test sets another.
/// </summary>
public sealed class ClientFailureMonitorTests
{
    private const string Account = "0123456789abcdef0123456789abcdef";
    private const string Thumbprint = "account-thumbprint";
    private const string Oid = "1.3.6.1.4.1.311.21.8.1000.1";

    /// <summary>The threshold these tests count a row against, unless a test sets another.</summary>
    private const int FailuresInARow = 3;

    private static readonly Identifier s_www = new(IdentifierType.Dns, "www.example.test");
    private static readonly ChallengeError s_error = new("urn:ietf:params:acme:error:connection", "Fetching http://www.example.test/ timed out.");

    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(2026, 12, 5, 8, 0, 0, TimeSpan.Zero));
    private readonly FakeAdminEventSink _sink = new();
    private readonly AdminConditionTrackers _trackers;
    private readonly ClientFailureMonitor _monitor;
    private int _failuresInARow = FailuresInARow;

    public ClientFailureMonitorTests()
    {
        _trackers = new AdminConditionTrackers(new AdminEventFloodControl(_sink, _clock, NullLogger<AdminEventFloodControl>.Instance), _clock);
        _monitor = new ClientFailureMonitor(_trackers, () => _failuresInARow);
    }

    private void FailValidation(Identifier identifier, bool targetRefused = false, string account = Account) =>
        _monitor.ValidationFailed(account, Thumbprint, identifier, "http-01", s_error, targetRefused, "correlation");

    private void Deny(string account = Account) =>
        _monitor.CertificationAuthorityDenied(account, Thumbprint, "CONTOSO-CA", "AcmeWebServer", Oid, "Denied by Policy Module", "correlation");

    private static Identifier Name(int index) => new(IdentifierType.Dns, $"host{index:D2}.example.test");

    [Fact]
    public void Two_failures_in_a_row_are_not_a_condition_and_the_third_is_with_what_finds_the_host()
    {
        FailValidation(s_www);
        _monitor.NoteSourceAddress(Account, "192.0.2.10");
        _clock.Advance(TimeSpan.FromHours(1));
        FailValidation(s_www);

        Assert.Empty(_sink.Written);

        _clock.Advance(TimeSpan.FromHours(1));
        FailValidation(s_www);

        AdminEvent raised = Assert.Single(_sink.Written);
        Assert.Equal(AdminEvents.ValidationFailing.Id, raised.Id);
        Assert.Equal($"ClientFailure/{Account}/dns:www.example.test", raised.Condition);
        Assert.Equal("2026-12-05T08:00:00Z", raised.Field(AdminFieldNames.Since));
        Assert.Equal("correlation", raised.Field(AdminFieldNames.CorrelationId));
        Assert.Equal(Account, raised.Field(AdminFieldNames.AccountId));
        Assert.Equal(Thumbprint, raised.Field(AdminFieldNames.AccountThumbprint));
        Assert.Equal("192.0.2.10", raised.Field(AdminFieldNames.SourceAddress));
        Assert.Equal("dns:www.example.test", raised.Field(AdminFieldNames.Identifier));
        Assert.Equal("http-01", raised.Field(AdminFieldNames.ChallengeType));
        Assert.Equal("3", raised.Field(AdminFieldNames.ConsecutiveFailures));
        Assert.Equal(s_error.Type, raised.Field(AdminFieldNames.ErrorType));
        Assert.Equal(s_error.Detail, raised.Field(AdminFieldNames.ErrorDetail));
    }

    [Fact]
    public void A_further_failure_writes_nothing_more_and_the_next_success_clears_it()
    {
        FailValidation(s_www);
        FailValidation(s_www);
        FailValidation(s_www);
        FailValidation(s_www);

        _monitor.ValidationSucceeded(Account, s_www, "success");

        Assert.Equal([AdminEvents.ValidationFailing.Id, AdminEvents.ClientFailureCleared.Id], _sink.Written.Select(written => written.Id));
        AdminEvent cleared = _sink.Written[1];
        Assert.Equal(_sink.Written[0].Condition, cleared.Condition);
        Assert.Equal("dns:www.example.test", cleared.Field(AdminFieldNames.Identifier));
        Assert.Equal("-", cleared.Field(AdminFieldNames.CertificateTemplate));
        Assert.Equal("success", cleared.Field(AdminFieldNames.CorrelationId));
        Assert.Equal("Succeeded", cleared.Field(AdminFieldNames.Resolution));
    }

    [Fact]
    public void A_client_that_stopped_trying_has_its_condition_written_again_after_a_day_by_the_flood_control()
    {
        AdminEventFloodControl floodControl = new(_sink, _clock, NullLogger<AdminEventFloodControl>.Instance);
        ClientFailureMonitor monitor = new(new AdminConditionTrackers(floodControl, _clock), () => FailuresInARow);

        for (int attempt = 0; attempt < FailuresInARow; attempt++)
        {
            monitor.ValidationFailed(Account, Thumbprint, s_www, "http-01", s_error, false, "correlation");
        }

        _clock.Advance(AdminEventFloodControl.RepeatInterval);
        floodControl.FlushSuppressed();

        Assert.Equal([AdminEvents.ValidationFailing.Id, AdminEvents.ValidationFailing.Id], _sink.Written.Select(written => written.Id));
        Assert.Equal(_sink.Written[0].Fields, _sink.Written[1].Fields);
    }

    [Fact]
    public void A_success_between_failures_starts_the_count_again()
    {
        FailValidation(s_www);
        FailValidation(s_www);
        _monitor.ValidationSucceeded(Account, s_www, "success");
        FailValidation(s_www);
        FailValidation(s_www);

        Assert.Empty(_sink.Written);

        FailValidation(s_www);

        Assert.Single(_sink.Written);
    }

    [Fact]
    public void A_condition_that_cleared_counts_from_the_first_failure_again_while_its_Account_has_other_pairs()
    {
        FailValidation(s_www);
        FailValidation(s_www);
        FailValidation(s_www);
        Deny();
        _monitor.ValidationSucceeded(Account, s_www, "success");

        Assert.Equal([AdminEvents.ValidationFailing.Id, AdminEvents.ClientFailureCleared.Id], _sink.Written.Select(written => written.Id));

        // The denial keeps the Account counted; the name's condition ended with its success, so
        // two failures are below the threshold again.
        FailValidation(s_www);
        FailValidation(s_www);

        Assert.Equal(2, _sink.Written.Count);

        FailValidation(s_www);

        Assert.Equal(AdminEvents.ValidationFailing.Id, _sink.Written[^1].Id);
        Assert.Equal("3", _sink.Written[^1].Field(AdminFieldNames.ConsecutiveFailures));
    }

    [Fact]
    public void A_success_with_nothing_counted_writes_nothing()
    {
        _monitor.ValidationSucceeded(Account, s_www, "success");
        FailValidation(Name(1));
        _monitor.ValidationSucceeded(Account, s_www, "success");
        _monitor.NoteSourceAddress("another-account", "192.0.2.99");

        Assert.Empty(_sink.Written);
    }

    [Fact]
    public void A_last_failure_the_address_policy_caused_is_written_as_a_refused_Validation_Target()
    {
        FailValidation(s_www);
        FailValidation(s_www);
        FailValidation(s_www, targetRefused: true);

        AdminEvent raised = Assert.Single(_sink.Written);
        Assert.Equal(AdminEvents.ValidationTargetRefused.Id, raised.Id);
        Assert.Equal("-", raised.Field(AdminFieldNames.SourceAddress));
    }

    [Fact]
    public void Failures_alternating_between_refused_and_unanswered_after_the_third_write_one_event_per_change_of_cause()
    {
        // A change of cause changes the remedy, the policy or the client, so it is news; a repeat
        // of the same cause is not. The hourly cap bounds how often the cause can change.
        FailValidation(s_www);
        FailValidation(s_www);
        FailValidation(s_www);
        FailValidation(s_www, targetRefused: true);
        FailValidation(s_www, targetRefused: true);
        FailValidation(s_www);
        FailValidation(s_www);
        FailValidation(s_www, targetRefused: true);

        int failing = AdminEvents.ValidationFailing.Id;
        int refused = AdminEvents.ValidationTargetRefused.Id;
        Assert.Equal([failing, refused, failing, refused], _sink.Written.Select(written => written.Id));
        Assert.Single(_sink.Written.Select(written => written.Condition).Distinct());
        Assert.Equal(["3", "4", "6", "8"], _sink.Written.Select(written => written.Field(AdminFieldNames.ConsecutiveFailures)));
    }

    [Fact]
    public void An_empty_source_address_keeps_the_one_known()
    {
        FailValidation(s_www);
        _monitor.NoteSourceAddress(Account, "192.0.2.10");
        _monitor.NoteSourceAddress(Account, "");
        FailValidation(s_www);
        FailValidation(s_www);

        Assert.Equal("192.0.2.10", Assert.Single(_sink.Written).Field(AdminFieldNames.SourceAddress));
    }

    [Fact]
    public void Three_denials_for_one_template_are_a_condition_that_the_next_certificate_from_it_clears()
    {
        Deny();
        Deny();
        Deny();
        _monitor.CertificateIssued(Account, Oid, "issued");

        Assert.Equal([AdminEvents.CertificationAuthorityDenying.Id, AdminEvents.ClientFailureCleared.Id], _sink.Written.Select(written => written.Id));
        AdminEvent raised = _sink.Written[0];
        Assert.Equal($"ClientFailure/{Account}/template:{Oid}", raised.Condition);
        Assert.Equal("CONTOSO-CA", raised.Field(AdminFieldNames.CertificationAuthority));
        Assert.Equal("AcmeWebServer", raised.Field(AdminFieldNames.CertificateTemplate));
        Assert.Equal("Denied by Policy Module", raised.Field(AdminFieldNames.Reason));
        Assert.Equal("-", _sink.Written[1].Field(AdminFieldNames.Identifier));
        Assert.Equal("AcmeWebServer", _sink.Written[1].Field(AdminFieldNames.CertificateTemplate));
    }

    [Fact]
    public void Accounts_are_counted_apart()
    {
        FailValidation(s_www);
        FailValidation(s_www, account: "another-account");
        FailValidation(s_www);

        Assert.Empty(_sink.Written);
    }

    [Fact]
    public void Beyond_ten_conditions_one_event_counts_them_all_until_the_Account_is_back_to_ten()
    {
        for (int round = 0; round < FailuresInARow; round++)
        {
            for (int index = 0; index < 12; index++)
            {
                FailValidation(Name(index));
            }
        }

        Assert.Equal(10, _sink.Written.Count(written => written.Id == AdminEvents.ValidationFailing.Id));
        AdminEvent summary = Assert.Single(_sink.Written, written => written.Id == AdminEvents.AccountFailuresPersist.Id);
        Assert.Equal("11", summary.Field(AdminFieldNames.Count));
        Assert.Equal($"AccountFailures/{Account}", summary.Condition);
        Assert.Equal(Account, summary.Field(AdminFieldNames.SampleIds));

        // Further failures of the twelfth pair change nothing the flood control would write again.
        FailValidation(Name(11));
        Assert.Equal(11, _sink.Written.Count);

        // One condition written singly clears; twelve open pairs leave eleven, still over ten.
        _monitor.ValidationSucceeded(Account, Name(0), "success");
        Assert.Equal(AdminEvents.ClientFailureCleared.Id, _sink.Written[^1].Id);

        // A slot is free, so the next failure of a pair held in the summary is written singly.
        FailValidation(Name(10));
        Assert.Equal(AdminEvents.ValidationFailing.Id, _sink.Written[^1].Id);
        Assert.Equal("dns:host10.example.test", _sink.Written[^1].Field(AdminFieldNames.Identifier));

        // A pair only in the summary succeeds: ten are left, and the summary clears.
        _monitor.ValidationSucceeded(Account, Name(11), "success");
        AdminEvent cleared = _sink.Written[^1];
        Assert.Equal(AdminEvents.AccountFailuresCleared.Id, cleared.Id);
        Assert.Equal("10", cleared.Field(AdminFieldNames.Count));
        Assert.Equal(summary.Field(AdminFieldNames.Since), cleared.Field(AdminFieldNames.Since));
        Assert.Equal("Succeeded", cleared.Field(AdminFieldNames.Resolution));
    }

    [Fact]
    public void A_pair_below_three_that_has_not_failed_for_thirty_days_is_forgotten()
    {
        FailValidation(s_www);
        FailValidation(s_www);
        FailValidation(Name(1));
        FailValidation(Name(1));
        FailValidation(Name(1));
        _clock.Advance(ClientFailureMonitor.ForgetAfter);

        FailValidation(s_www);
        FailValidation(s_www);

        // Name(1) was a condition and is cleared as no longer seen; s_www was forgotten and is at two again.
        Assert.Equal([AdminEvents.ValidationFailing.Id, AdminEvents.ClientFailureCleared.Id], _sink.Written.Select(written => written.Id));

        _clock.Advance(TimeSpan.FromMinutes(30));
        FailValidation(s_www);

        Assert.Equal(3, _sink.Written.Count);
    }

    [Fact]
    public void A_success_thirty_days_after_the_last_failure_finds_the_condition_cleared_as_no_longer_seen()
    {
        FailValidation(s_www);
        FailValidation(s_www);
        FailValidation(s_www);
        _clock.Advance(ClientFailureMonitor.ForgetAfter);

        _monitor.ValidationSucceeded(Account, s_www, "success");

        Assert.Equal([AdminEvents.ValidationFailing.Id, AdminEvents.ClientFailureCleared.Id], _sink.Written.Select(written => written.Id));
        AdminEvent cleared = _sink.Written[^1];
        Assert.Equal("NoLongerSeen", cleared.Field(AdminFieldNames.Resolution));
        Assert.Equal("-", cleared.Field(AdminFieldNames.CorrelationId));
    }

    [Fact]
    public void An_Account_whose_pairs_are_all_forgotten_is_forgotten_with_them()
    {
        FailValidation(s_www);
        _clock.Advance(ClientFailureMonitor.ForgetAfter + ClientFailureMonitor.PruneInterval);
        _monitor.ValidationSucceeded("another-account", s_www, "success");
        _monitor.NoteSourceAddress(Account, "192.0.2.10");
        FailValidation(s_www);
        FailValidation(s_www);
        FailValidation(s_www);

        Assert.Equal("-", Assert.Single(_sink.Written).Field(AdminFieldNames.SourceAddress));
    }

    [Fact]
    public void Deactivating_the_Account_clears_each_condition_and_the_summary_and_forgets_its_counts()
    {
        for (int round = 0; round < FailuresInARow; round++)
        {
            for (int index = 0; index < 11; index++)
            {
                FailValidation(Name(index));
            }

            FailValidation(s_www, account: "another-account");
        }

        FailValidation(Name(20));
        int raised = _sink.Written.Count;

        _monitor.AccountDeactivated(Account, "deactivation");

        AdminEvent[] cleared = [.. _sink.Written.Skip(raised)];
        Assert.Equal(11, cleared.Length);
        Assert.All(cleared[..10], written =>
        {
            Assert.Equal(AdminEvents.ClientFailureCleared.Id, written.Id);
            Assert.Equal("AccountDeactivated", written.Field(AdminFieldNames.Resolution));
            Assert.Equal("deactivation", written.Field(AdminFieldNames.CorrelationId));
        });
        Assert.Equal(AdminEvents.AccountFailuresCleared.Id, cleared[10].Id);
        Assert.Equal("0", cleared[10].Field(AdminFieldNames.Count));
        Assert.Equal("AccountDeactivated", cleared[10].Field(AdminFieldNames.Resolution));

        // Its counts are gone: two more failures are not a condition, and the other Account's stays.
        FailValidation(Name(0));
        FailValidation(Name(20));
        FailValidation(Name(20));
        _monitor.ValidationSucceeded(Account, Name(1), "success");
        Assert.Equal(raised + 11, _sink.Written.Count);

        _monitor.ValidationSucceeded("another-account", s_www, "success");
        Assert.Equal("Succeeded", _sink.Written[^1].Field(AdminFieldNames.Resolution));
    }

    [Fact]
    public void Deactivating_an_Account_with_nothing_reported_writes_nothing()
    {
        _monitor.AccountDeactivated(Account, "deactivation");
        FailValidation(s_www);
        FailValidation(s_www);
        _monitor.AccountDeactivated(Account, "deactivation");
        FailValidation(s_www);

        Assert.Empty(_sink.Written);
    }

    [Fact]
    public void A_reported_pair_that_has_not_failed_for_thirty_days_is_cleared_as_no_longer_seen_then_forgotten()
    {
        FailValidation(s_www);
        FailValidation(s_www);
        FailValidation(s_www);
        Deny();
        Deny();
        Deny();
        _clock.Advance(TimeSpan.FromDays(10));
        Deny();

        _clock.Advance(ClientFailureMonitor.ForgetAfter - TimeSpan.FromDays(10));

        Assert.True(_trackers.Tick());

        // The template's fourth denial, ten days on, was the 24-hour repeat of its condition.
        AdminEvent cleared = _sink.Written[^1];
        Assert.Equal(4, _sink.Written.Count);
        Assert.Equal(AdminEvents.ClientFailureCleared.Id, cleared.Id);
        Assert.Equal(_sink.Written[0].Condition, cleared.Condition);
        Assert.Equal("NoLongerSeen", cleared.Field(AdminFieldNames.Resolution));
        Assert.Equal("-", cleared.Field(AdminFieldNames.CorrelationId));
        Assert.Equal("2026-12-05T08:00:00Z", cleared.Field(AdminFieldNames.Since));

        // Not due again within the interval, and the template's pair, failed ten days later, stays.
        Assert.False(_trackers.Tick());
        _clock.Advance(TimeSpan.FromDays(10));
        Assert.True(_trackers.Tick());
        Assert.Equal(AdminEvents.ClientFailureCleared.Id, _sink.Written[^1].Id);
        Assert.Equal("AcmeWebServer", _sink.Written[^1].Field(AdminFieldNames.CertificateTemplate));

        // Forgotten: the next failure counts from one.
        FailValidation(s_www);
        FailValidation(s_www);
        Assert.Equal(5, _sink.Written.Count);
    }

    [Fact]
    public void A_summary_whose_pairs_age_out_is_cleared_as_no_longer_seen()
    {
        for (int round = 0; round < FailuresInARow; round++)
        {
            for (int index = 0; index < 11; index++)
            {
                FailValidation(Name(index));
            }
        }

        _clock.Advance(ClientFailureMonitor.ForgetAfter);
        _trackers.Tick();

        AdminEvent cleared = _sink.Written[^1];
        Assert.Equal(AdminEvents.AccountFailuresCleared.Id, cleared.Id);
        Assert.Equal("0", cleared.Field(AdminFieldNames.Count));
        Assert.Equal("NoLongerSeen", cleared.Field(AdminFieldNames.Resolution));
        Assert.Equal(10, _sink.Written.Count(written => written.Id == AdminEvents.ClientFailureCleared.Id));
    }

    [Fact]
    public void At_a_threshold_of_one_the_first_failure_of_each_kind_is_a_condition()
    {
        _failuresInARow = 1;

        FailValidation(s_www);
        FailValidation(Name(1), targetRefused: true);
        Deny();

        Assert.Equal(
            [AdminEvents.ValidationFailing.Id, AdminEvents.ValidationTargetRefused.Id, AdminEvents.CertificationAuthorityDenying.Id],
            _sink.Written.Select(written => written.Id));
        Assert.All(_sink.Written, written => Assert.Equal("1", written.Field(AdminFieldNames.ConsecutiveFailures)));
    }

    [Fact]
    public void At_a_threshold_of_one_a_success_clears_the_condition_and_the_next_failure_raises_it_again()
    {
        _failuresInARow = 1;

        Deny();
        _monitor.CertificateIssued(Account, Oid, "issued");
        Deny();

        Assert.Equal(
            [AdminEvents.CertificationAuthorityDenying.Id, AdminEvents.ClientFailureCleared.Id, AdminEvents.CertificationAuthorityDenying.Id],
            _sink.Written.Select(written => written.Id));
        Assert.Equal("1", _sink.Written[^1].Field(AdminFieldNames.ConsecutiveFailures));
    }

    [Fact]
    public void Denials_are_a_condition_at_the_third_and_not_before_and_a_certificate_between_them_starts_the_count_again()
    {
        Deny();
        Deny();
        _monitor.CertificateIssued(Account, Oid, "issued");
        Deny();
        Deny();

        Assert.Empty(_sink.Written);

        Deny();

        Assert.Equal("3", Assert.Single(_sink.Written).Field(AdminFieldNames.ConsecutiveFailures));
    }

    [Fact]
    public void A_lower_threshold_raises_nothing_until_the_pair_fails_again()
    {
        FailValidation(s_www);
        FailValidation(s_www);
        Deny();
        Deny();

        _failuresInARow = 1;
        _clock.Advance(ClientFailureMonitor.PruneInterval);
        _trackers.Tick();

        Assert.Empty(_sink.Written);

        FailValidation(s_www);

        AdminEvent raised = Assert.Single(_sink.Written);
        Assert.Equal(AdminEvents.ValidationFailing.Id, raised.Id);
        Assert.Equal("3", raised.Field(AdminFieldNames.ConsecutiveFailures));
    }

    [Fact]
    public void A_higher_threshold_counts_a_pair_not_yet_a_condition_against_the_new_value()
    {
        FailValidation(s_www);
        FailValidation(s_www);

        _failuresInARow = 5;
        FailValidation(s_www);
        FailValidation(s_www);

        Assert.Empty(_sink.Written);

        FailValidation(s_www);

        Assert.Equal("5", Assert.Single(_sink.Written).Field(AdminFieldNames.ConsecutiveFailures));
    }

    [Fact]
    public void A_higher_threshold_clears_no_condition_and_a_further_failure_keeps_it_raised()
    {
        FailValidation(s_www);
        FailValidation(s_www);
        FailValidation(s_www);

        _failuresInARow = 10;
        FailValidation(s_www);
        FailValidation(s_www, targetRefused: true);

        Assert.Equal([AdminEvents.ValidationFailing.Id, AdminEvents.ValidationTargetRefused.Id], _sink.Written.Select(written => written.Id));
        Assert.Equal("5", _sink.Written[^1].Field(AdminFieldNames.ConsecutiveFailures));

        _monitor.ValidationSucceeded(Account, s_www, "success");

        Assert.Equal(AdminEvents.ClientFailureCleared.Id, _sink.Written[^1].Id);
        Assert.Equal("Succeeded", _sink.Written[^1].Field(AdminFieldNames.Resolution));
    }

    [Fact]
    public void A_higher_threshold_keeps_counting_the_conditions_held_in_the_summary()
    {
        for (int round = 0; round < FailuresInARow; round++)
        {
            for (int index = 0; index < 12; index++)
            {
                FailValidation(Name(index));
            }
        }

        _failuresInARow = 10;

        // A pair held only in the summary fails again: it is still one of the eleven, and nothing
        // new is written.
        FailValidation(Name(11));
        Assert.Equal(11, _sink.Written.Count);

        // One condition written singly clears: eleven are left, still over ten.
        _monitor.ValidationSucceeded(Account, Name(0), "success");
        Assert.Equal(AdminEvents.ClientFailureCleared.Id, _sink.Written[^1].Id);

        // A slot is free, so the next failure of a pair held in the summary is written singly,
        // although it is below the new threshold.
        FailValidation(Name(10));
        Assert.Equal(AdminEvents.ValidationFailing.Id, _sink.Written[^1].Id);
        Assert.Equal("dns:host10.example.test", _sink.Written[^1].Field(AdminFieldNames.Identifier));

        // A pair only in the summary succeeds: ten are left, and the summary clears.
        _monitor.ValidationSucceeded(Account, Name(11), "success");
        AdminEvent cleared = _sink.Written[^1];
        Assert.Equal(AdminEvents.AccountFailuresCleared.Id, cleared.Id);
        Assert.Equal("10", cleared.Field(AdminFieldNames.Count));
    }

    [Fact]
    public void A_lower_threshold_does_not_count_a_pair_that_has_not_failed_since_in_the_summary()
    {
        for (int round = 0; round < FailuresInARow; round++)
        {
            for (int index = 0; index < 11; index++)
            {
                FailValidation(Name(index));
            }
        }

        FailValidation(s_www);
        _failuresInARow = 1;

        // Eleven conditions, s_www not among them: one success leaves ten, and the summary clears.
        _monitor.ValidationSucceeded(Account, Name(0), "success");

        AdminEvent cleared = _sink.Written[^1];
        Assert.Equal(AdminEvents.AccountFailuresCleared.Id, cleared.Id);
        Assert.Equal("10", cleared.Field(AdminFieldNames.Count));
    }
}
