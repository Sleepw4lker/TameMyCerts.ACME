using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// The time one Validation attempt has, and how it ended: the attempt's deadline and each step's
/// limit run on the attempt's clock, which is a fake here, so every timeout is driven by moving it
/// and no test waits on a real timer; and the exception an attempt ended with becomes its Failure
/// Class and fixed words in one place.
/// </summary>
public sealed class ValidationAttemptBudgetTests
{
    private static readonly TimeSpan s_attempt = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan s_tick = TimeSpan.FromTicks(1);
    private static readonly IPAddress s_ipv4 = IPAddress.Parse("192.0.2.10");
    private static readonly IPAddress s_ipv6 = IPAddress.Parse("2001:db8::10");

    private static ValidationAttemptBudget Budget(FakeTimeProvider clock) => CallerBudget(clock, TestContext.Current.CancellationToken);

    private static ValidationAttemptBudget CallerBudget(FakeTimeProvider clock, CancellationToken cancellationToken) =>
        new(clock, s_attempt, cancellationToken);

    // The attempt's deadline

    [Fact]
    public void The_attempt_s_token_is_cancelled_when_its_time_runs_out_and_not_a_tick_before()
    {
        FakeTimeProvider clock = new();
        using ValidationAttemptBudget budget = Budget(clock);

        clock.Advance(s_attempt - s_tick);
        Assert.False(budget.Token.IsCancellationRequested);

        clock.Advance(s_tick);
        Assert.True(budget.Token.IsCancellationRequested);
        Assert.Equal(s_attempt, budget.Limit);
    }

    [Fact]
    public void The_caller_s_cancellation_cancels_the_attempt_whatever_its_time()
    {
        FakeTimeProvider clock = new();
        using CancellationTokenSource caller = new();
        using ValidationAttemptBudget budget = CallerBudget(clock, caller.Token);

        caller.Cancel();

        Assert.True(budget.Token.IsCancellationRequested);
    }

    [Fact]
    public void An_attempt_without_a_limit_of_its_own_is_never_cut_off_by_time()
    {
        FakeTimeProvider clock = new();
        using ValidationAttemptBudget budget = new(clock, Timeout.InfiniteTimeSpan, TestContext.Current.CancellationToken);

        clock.Advance(TimeSpan.FromDays(1));

        Assert.False(budget.Token.IsCancellationRequested);
    }

    [Fact]
    public void A_connection_has_ten_seconds_unless_the_budget_says_otherwise()
    {
        FakeTimeProvider clock = new();
        using ValidationAttemptBudget budget = Budget(clock);
        using ValidationAttemptBudget shorter = new(clock, s_attempt, TestContext.Current.CancellationToken) { ConnectLimit = TimeSpan.FromSeconds(3) };

        Assert.Equal(TimeSpan.FromSeconds(10), budget.ConnectLimit);
        Assert.Equal(TimeSpan.FromSeconds(3), shorter.ConnectLimit);
    }

    // Steps

    [Fact]
    public void A_step_is_cancelled_when_its_own_limit_runs_out_and_the_attempt_goes_on()
    {
        FakeTimeProvider clock = new();
        using ValidationAttemptBudget budget = Budget(clock);

        CancellationToken step = budget.Step(ValidationStep.Connect, TimeSpan.FromSeconds(10));
        clock.Advance(TimeSpan.FromSeconds(10) - s_tick);
        Assert.False(step.IsCancellationRequested);

        clock.Advance(s_tick);
        Assert.True(step.IsCancellationRequested);
        Assert.False(budget.Token.IsCancellationRequested);
    }

    [Fact]
    public void A_step_is_cancelled_with_the_attempt()
    {
        FakeTimeProvider clock = new();
        using CancellationTokenSource caller = new();
        using ValidationAttemptBudget budget = CallerBudget(clock, caller.Token);
        CancellationToken step = budget.Step(ValidationStep.Connect, TimeSpan.FromSeconds(10));

        caller.Cancel();

        Assert.True(step.IsCancellationRequested);
    }

    [Fact]
    public void A_step_whose_limit_reaches_past_what_is_left_of_the_attempt_ends_with_the_attempt()
    {
        FakeTimeProvider clock = new();
        using ValidationAttemptBudget budget = Budget(clock);
        clock.Advance(TimeSpan.FromSeconds(25));

        CancellationToken step = budget.Step(ValidationStep.Connect, TimeSpan.FromSeconds(10));

        Assert.Equal(budget.Token, step);
        clock.Advance(TimeSpan.FromSeconds(5) - s_tick);
        Assert.False(step.IsCancellationRequested);
        clock.Advance(s_tick);
        Assert.True(step.IsCancellationRequested);
    }

    [Fact]
    public void A_step_whose_limit_is_exactly_what_is_left_of_the_attempt_is_the_attempt_s_own()
    {
        FakeTimeProvider clock = new();
        using ValidationAttemptBudget budget = Budget(clock);
        clock.Advance(TimeSpan.FromSeconds(20));

        Assert.Equal(budget.Token, budget.Step(ValidationStep.HttpFetch, TimeSpan.FromSeconds(10)));
        Assert.NotEqual(budget.Token, budget.Step(ValidationStep.HttpFetch, TimeSpan.FromSeconds(10) - s_tick));
    }

    [Fact]
    public void A_step_of_an_attempt_without_a_limit_of_its_own_has_its_own()
    {
        FakeTimeProvider clock = new();
        using ValidationAttemptBudget budget = new(clock, Timeout.InfiniteTimeSpan, TestContext.Current.CancellationToken);

        CancellationToken step = budget.Step(ValidationStep.Connect, TimeSpan.FromSeconds(10));
        clock.Advance(TimeSpan.FromSeconds(10));

        Assert.True(step.IsCancellationRequested);
        Assert.False(budget.Token.IsCancellationRequested);
    }

    [Fact]
    public void An_ended_attempt_takes_no_more_steps_and_ends_only_once()
    {
        FakeTimeProvider clock = new();
        ValidationAttemptBudget budget = Budget(clock);
        _ = budget.Step(ValidationStep.Connect, TimeSpan.FromSeconds(10));

        budget.Dispose();
        budget.Dispose();

        // Refused by the budget itself, not by whatever token source it would have reached next.
        ObjectDisposedException refused = Assert.Throws<ObjectDisposedException>(() => budget.Step(ValidationStep.Connect, TimeSpan.FromSeconds(10)));
        Assert.Equal(typeof(ValidationAttemptBudget).FullName, refused.ObjectName);
    }

    [Fact]
    public void An_attempt_is_classed_by_an_exception_it_ended_with_and_never_by_none()
    {
        using ValidationAttemptBudget budget = Budget(new FakeTimeProvider());

        Assert.Equal("exception", Assert.Throws<ArgumentNullException>(() => budget.Classify(null!)).ParamName);
    }

    [Fact]
    public void An_attempt_needs_a_clock()
    {
        Assert.Equal(
            "clock",
            Assert.Throws<ArgumentNullException>(() => new ValidationAttemptBudget(null!, s_attempt, TestContext.Current.CancellationToken)).ParamName);
    }

    [Fact]
    public void An_ended_attempt_has_no_token_left_to_hand_out()
    {
        ValidationAttemptBudget budget = Budget(new FakeTimeProvider());

        budget.Dispose();

        Assert.Throws<ObjectDisposedException>(() => budget.Token);
    }

    [Fact]
    public void An_ended_attempt_s_deadline_no_longer_runs_so_how_it_ended_stays_as_it_was()
    {
        // A step ran out and the attempt ended before its own time did: it ended by the step's
        // limit, and the attempt's deadline passing afterwards does not make it the attempt's.
        FakeTimeProvider clock = new();
        ValidationAttemptBudget budget = Budget(clock);
        _ = budget.Step(ValidationStep.Connect, TimeSpan.FromSeconds(10));
        clock.Advance(TimeSpan.FromSeconds(10));

        budget.Dispose();
        clock.Advance(s_attempt);

        Assert.Equal(ValidationAttemptCutOff.Step, budget.Classify(new OperationCanceledException()).CutOff);
    }

    // Connections, on the attempt's clock

    [Fact]
    public async Task A_connection_that_does_not_answer_falls_back_when_its_limit_on_the_attempt_s_clock_runs_out()
    {
        FakeTimeProvider clock = new();
        using ValidationAttemptBudget budget = Budget(clock);
        TaskCompletionSource<CancellationToken> stalled = new(TaskCreationOptions.RunContinuationsAsynchronously);

        Task<string> connecting = AddressFallback.ConnectAsync(
            [s_ipv6, s_ipv4],
            async (address, token) =>
            {
                if (address.AddressFamily is AddressFamily.InterNetworkV6)
                {
                    stalled.TrySetResult(token);
                    await Task.Delay(Timeout.Infinite, token);
                }

                return address.ToString();
            },
            budget,
            budget.Connection);
        CancellationToken first = await stalled.Task.WaitAsync(s_attempt, TestContext.Current.CancellationToken);

        clock.Advance(TimeSpan.FromSeconds(10) - s_tick);
        Assert.False(first.IsCancellationRequested);
        clock.Advance(s_tick);

        Assert.Equal("192.0.2.10", await connecting.WaitAsync(s_attempt, TestContext.Current.CancellationToken));
        Assert.Equal(ValidationAttemptClass.ConnectTimeout, budget.Connection.EarlierAddressFailure);
        Assert.True(budget.Connection.Connected);
    }

    [Fact]
    public async Task A_connection_still_waiting_at_the_attempt_s_deadline_ends_the_attempt_as_a_connect_timeout()
    {
        FakeTimeProvider clock = new();
        using ValidationAttemptBudget budget = Budget(clock);
        clock.Advance(TimeSpan.FromSeconds(25));
        TaskCompletionSource stalled = new(TaskCreationOptions.RunContinuationsAsynchronously);

        Task<string> connecting = AddressFallback.ConnectAsync<string>(
            [s_ipv4],
            async (_, token) =>
            {
                stalled.TrySetResult();
                await Task.Delay(Timeout.Infinite, token);

                throw new InvalidOperationException("An infinite wait ended without its token being cancelled.");
            },
            budget,
            budget.Connection);
        await stalled.Task.WaitAsync(s_attempt, TestContext.Current.CancellationToken);
        clock.Advance(TimeSpan.FromSeconds(5));

        OperationCanceledException cancelled = await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => connecting.WaitAsync(s_attempt, TestContext.Current.CancellationToken));

        Assert.Equal(
            new ValidationAttemptEnd(ValidationAttemptCutOff.Attempt, null, ValidationAttemptClass.ConnectTimeout, "timed out after 30 seconds"),
            budget.Classify(cancelled));
    }

    // How the attempt ended: which limit

    [Fact]
    public void A_cancellation_by_the_caller_is_the_caller_s()
    {
        FakeTimeProvider clock = new();
        using CancellationTokenSource caller = new();
        using ValidationAttemptBudget budget = CallerBudget(clock, caller.Token);
        clock.Advance(s_attempt);

        caller.Cancel();

        Assert.Equal(
            new ValidationAttemptEnd(ValidationAttemptCutOff.Caller, null, ValidationAttemptClass.Other, "the attempt was cancelled"),
            budget.Classify(new OperationCanceledException(caller.Token)));
    }

    [Fact]
    public void A_cancellation_after_a_step_s_own_limit_ran_out_is_that_step_s()
    {
        FakeTimeProvider clock = new();
        using ValidationAttemptBudget budget = Budget(clock);
        budget.Connection.Trying(s_ipv4, null);
        _ = budget.Step(ValidationStep.Connect, TimeSpan.FromSeconds(2.5));

        clock.Advance(TimeSpan.FromSeconds(2.5));

        Assert.Equal(
            new ValidationAttemptEnd(ValidationAttemptCutOff.Step, ValidationStep.Connect, ValidationAttemptClass.ConnectTimeout, "timed out after 2.5 seconds"),
            budget.Classify(new TaskCanceledException()));
    }

    [Fact]
    public void A_limit_is_worded_in_seconds_to_two_decimal_places_at_most()
    {
        FakeTimeProvider clock = new();
        using ValidationAttemptBudget budget = Budget(clock);
        budget.Connection.Trying(s_ipv4, null);
        _ = budget.Step(ValidationStep.Connect, TimeSpan.FromMilliseconds(1234));

        clock.Advance(TimeSpan.FromMilliseconds(1234));

        Assert.Equal("timed out after 1.23 seconds", budget.Classify(new TaskCanceledException()).Detail);
    }

    [Fact]
    public void A_cancellation_once_the_attempt_s_time_ran_out_is_the_attempt_s_even_when_a_step_s_ran_out_too()
    {
        FakeTimeProvider clock = new();
        using ValidationAttemptBudget budget = Budget(clock);
        _ = budget.Step(ValidationStep.Connect, TimeSpan.FromSeconds(10));

        clock.Advance(s_attempt);

        Assert.Equal(ValidationAttemptCutOff.Attempt, budget.Classify(new TaskCanceledException()).CutOff);
    }

    [Fact]
    public void A_cancellation_no_limit_of_the_budget_explains_is_the_transport_s_own_timeout_and_counts_as_the_attempt_s()
    {
        FakeTimeProvider clock = new();
        using ValidationAttemptBudget budget = Budget(clock);
        _ = budget.Step(ValidationStep.Connect, TimeSpan.FromSeconds(10));

        Assert.Equal(
            new ValidationAttemptEnd(ValidationAttemptCutOff.Attempt, null, ValidationAttemptClass.Other, "timed out after 30 seconds"),
            budget.Classify(new TaskCanceledException()));
    }

    // How the attempt ended: how far it got when its time ran out

    [Fact]
    public void An_attempt_whose_time_ran_out_before_any_connection_was_tried_is_other()
    {
        FakeTimeProvider clock = new();
        using ValidationAttemptBudget budget = Budget(clock);

        Assert.Equal(ValidationAttemptClass.Other, budget.Classify(new OperationCanceledException()).Class);
    }

    [Fact]
    public void An_attempt_whose_time_ran_out_while_connecting_is_a_connect_timeout()
    {
        FakeTimeProvider clock = new();
        using ValidationAttemptBudget budget = Budget(clock);
        _ = budget.Step(ValidationStep.TlsHandshake, s_attempt);
        budget.Connection.Trying(s_ipv4, null);

        Assert.Equal(ValidationAttemptClass.ConnectTimeout, budget.Classify(new OperationCanceledException()).Class);
    }

    [Theory]
    [InlineData(ValidationStep.TlsHandshake, ValidationAttemptClass.Tls)]
    [InlineData(ValidationStep.HttpFetch, ValidationAttemptClass.HttpAnswer)]
    public void An_attempt_whose_time_ran_out_once_connected_is_classed_by_what_the_connection_was_for(ValidationStep layer, ValidationAttemptClass expected)
    {
        FakeTimeProvider clock = new();
        using ValidationAttemptBudget budget = Budget(clock);
        _ = budget.Step(layer, s_attempt);
        Connected(budget);

        Assert.Equal(expected, budget.Classify(new OperationCanceledException()).Class);
    }

    [Fact]
    public void An_attempt_connected_for_nothing_the_budget_was_told_of_is_other()
    {
        FakeTimeProvider clock = new();
        using ValidationAttemptBudget budget = Budget(clock);
        Connected(budget);

        Assert.Equal(ValidationAttemptClass.Other, budget.Classify(new OperationCanceledException()).Class);
    }

    [Fact]
    public void A_connection_step_does_not_change_what_the_connection_is_for()
    {
        FakeTimeProvider clock = new();
        using ValidationAttemptBudget budget = Budget(clock);
        _ = budget.Step(ValidationStep.HttpFetch, s_attempt);
        _ = budget.Step(ValidationStep.Connect, TimeSpan.FromSeconds(10));
        Connected(budget);

        Assert.Equal(ValidationAttemptClass.HttpAnswer, budget.Classify(new OperationCanceledException()).Class);
    }

    [Fact]
    public void A_redirect_hop_still_connecting_when_the_time_ran_out_is_a_connect_timeout_though_the_hop_before_it_connected()
    {
        // Each hop's connection replaces what the one before it left: the attempt ended on a
        // connection that was never made, not on the one that answered the redirect.
        FakeTimeProvider clock = new();
        using ValidationAttemptBudget budget = Budget(clock);
        _ = budget.Step(ValidationStep.HttpFetch, s_attempt);
        Connected(budget);

        budget.Connection.Trying(IPAddress.Parse("198.51.100.10"), null);

        Assert.Equal(ValidationAttemptClass.ConnectTimeout, budget.Classify(new OperationCanceledException()).Class);
    }

    [Fact]
    public void An_attempt_whose_time_ran_out_asking_a_zone_s_name_servers_got_no_answer_until_one_answered()
    {
        FakeTimeProvider clock = new();
        using ValidationAttemptBudget budget = Budget(clock);
        Assert.Null(budget.Zone);

        budget.Asking("example.test");
        Assert.Equal(ValidationAttemptClass.DnsNoAnswer, budget.Classify(new OperationCanceledException()).Class);

        budget.Answered();
        Assert.Equal(ValidationAttemptClass.DnsAnswer, budget.Classify(new OperationCanceledException()).Class);

        budget.Asking("example.net");
        Assert.Equal(ValidationAttemptClass.DnsNoAnswer, budget.Classify(new OperationCanceledException()).Class);
        Assert.Equal("example.net", budget.Zone);
    }

    // How the attempt ended: the exception

    [Theory]
    [InlineData(SocketError.ConnectionRefused, ValidationAttemptClass.Refused, "the connection was refused")]
    [InlineData(SocketError.TimedOut, ValidationAttemptClass.ConnectTimeout, "the connection timed out")]
    [InlineData(SocketError.NetworkUnreachable, ValidationAttemptClass.NetworkUnreachable, "the host was unreachable")]
    [InlineData(SocketError.HostUnreachable, ValidationAttemptClass.HostUnreachable, "the host was unreachable")]
    [InlineData(SocketError.HostNotFound, ValidationAttemptClass.Other, "the host name does not resolve")]
    [InlineData(SocketError.AccessDenied, ValidationAttemptClass.Other, "the connection failed (AccessDenied)")]
    public void A_failed_connection_is_classed_by_its_socket_error_and_worded_without_the_platform_s_message(
        SocketError error,
        ValidationAttemptClass expected,
        string words)
    {
        using ValidationAttemptBudget budget = Budget(new FakeTimeProvider());

        ValidationAttemptEnd ended = budget.Classify(new SocketException((int)error, "Exception from 198.51.100.99"));

        Assert.Equal(new ValidationAttemptEnd(ValidationAttemptCutOff.None, null, expected, words), ended);
    }

    [Fact]
    public void A_failed_connection_is_never_read_as_a_limit_even_when_one_ran_out()
    {
        FakeTimeProvider clock = new();
        using ValidationAttemptBudget budget = Budget(clock);
        clock.Advance(s_attempt);

        ValidationAttemptEnd ended = budget.Classify(new SocketException((int)SocketError.OperationAborted));

        Assert.Equal(ValidationAttemptCutOff.None, ended.CutOff);
        Assert.Equal(ValidationAttemptClass.Other, ended.Class);
    }

    [Fact]
    public void A_fallback_that_connected_nowhere_is_worded_by_each_address_tried()
    {
        using ValidationAttemptBudget budget = Budget(new FakeTimeProvider());

        ValidationAttemptEnd ended = budget.Classify(
            new AddressConnectException(SocketError.TimedOut, "No address could be connected to: 192.0.2.10 timed out after 10 seconds"));

        Assert.Equal(ValidationAttemptClass.ConnectTimeout, ended.Class);
        Assert.Equal("No address could be connected to: 192.0.2.10 timed out after 10 seconds", ended.Detail);
    }

    [Fact]
    public void A_transport_failure_around_a_failed_connection_is_classed_and_worded_by_the_connection()
    {
        using ValidationAttemptBudget budget = Budget(new FakeTimeProvider());

        ValidationAttemptEnd ended = budget.Classify(
            new HttpRequestException(HttpRequestError.ConnectionError, "Exception from 198.51.100.99", new SocketException((int)SocketError.HostUnreachable)));

        Assert.Equal(new ValidationAttemptEnd(ValidationAttemptCutOff.None, null, ValidationAttemptClass.HostUnreachable, "the host was unreachable"), ended);
    }

    [Theory]
    [InlineData(HttpRequestError.Unknown, "the request failed")]
    [InlineData(HttpRequestError.ConnectionError, "the connection failed")]
    [InlineData(HttpRequestError.ResponseEnded, "the connection closed before the response was complete")]
    [InlineData(HttpRequestError.InvalidResponse, "the response is not valid HTTP")]
    [InlineData(HttpRequestError.HttpProtocolError, "the response is not valid HTTP")]
    public void A_transport_failure_once_connected_is_an_answer_in_the_transport_s_class(HttpRequestError error, string words)
    {
        using ValidationAttemptBudget budget = Budget(new FakeTimeProvider());
        _ = budget.Step(ValidationStep.HttpFetch, s_attempt);
        Connected(budget);

        ValidationAttemptEnd ended = budget.Classify(new HttpRequestException(error, "Exception from 198.51.100.99"));

        Assert.Equal(new ValidationAttemptEnd(ValidationAttemptCutOff.None, null, ValidationAttemptClass.HttpAnswer, words), ended);
    }

    [Fact]
    public void A_transport_failure_before_a_connection_was_made_is_other()
    {
        using ValidationAttemptBudget budget = Budget(new FakeTimeProvider());
        _ = budget.Step(ValidationStep.HttpFetch, s_attempt);

        Assert.Equal(ValidationAttemptClass.Other, budget.Classify(new HttpRequestException(HttpRequestError.ConnectionError)).Class);
    }

    [Fact]
    public void A_TLS_failure_on_a_redirect_to_HTTPS_is_tls_whether_or_not_connected()
    {
        using ValidationAttemptBudget budget = Budget(new FakeTimeProvider());

        ValidationAttemptEnd ended = budget.Classify(new HttpRequestException(HttpRequestError.SecureConnectionError, "Exception from 198.51.100.99"));

        Assert.Equal(new ValidationAttemptEnd(ValidationAttemptCutOff.None, null, ValidationAttemptClass.Tls, "the TLS handshake failed"), ended);
    }

    [Fact]
    public void A_connection_that_broke_off_in_the_TLS_handshake_is_tls()
    {
        using ValidationAttemptBudget budget = Budget(new FakeTimeProvider());
        _ = budget.Step(ValidationStep.TlsHandshake, s_attempt);

        ValidationAttemptEnd ended = budget.Classify(new IOException("Exception from 198.51.100.99"));

        Assert.Equal(
            new ValidationAttemptEnd(ValidationAttemptCutOff.None, null, ValidationAttemptClass.Tls, "the connection broke off during the TLS handshake"),
            ended);
    }

    [Fact]
    public void A_body_that_broke_off_is_an_answer_worded_without_what_the_transport_says_of_its_length()
    {
        using ValidationAttemptBudget budget = Budget(new FakeTimeProvider());
        _ = budget.Step(ValidationStep.HttpFetch, s_attempt);

        ValidationAttemptEnd ended = budget.Classify(
            new HttpIOException(HttpRequestError.ResponseEnded, "The response ended prematurely, with at least 95 additional bytes expected."));

        Assert.Equal(
            new ValidationAttemptEnd(
                ValidationAttemptCutOff.None,
                null,
                ValidationAttemptClass.HttpAnswer,
                "the response ended before its body was complete, or its body could not be read"),
            ended);
    }

    [Fact]
    public void A_connection_that_broke_off_before_the_attempt_said_what_it_was_for_is_other()
    {
        using ValidationAttemptBudget budget = Budget(new FakeTimeProvider());

        Assert.Equal(ValidationAttemptClass.Other, budget.Classify(new IOException()).Class);
    }

    [Fact]
    public void A_handshake_that_failed_is_tls()
    {
        using ValidationAttemptBudget budget = Budget(new FakeTimeProvider());

        ValidationAttemptEnd ended = budget.Classify(new AuthenticationException("Exception from 198.51.100.99"));

        Assert.Equal(new ValidationAttemptEnd(ValidationAttemptCutOff.None, null, ValidationAttemptClass.Tls, "the TLS handshake failed"), ended);
    }

    [Theory]
    [InlineData(DnsQueryFailure.Refused, ValidationAttemptClass.Refused, "the DNS server refused the connection")]
    [InlineData(DnsQueryFailure.TimedOut, ValidationAttemptClass.DnsNoAnswer, "the DNS server did not answer in time")]
    [InlineData(DnsQueryFailure.Unreachable, ValidationAttemptClass.DnsNoAnswer, "the DNS server could not be reached")]
    [InlineData(DnsQueryFailure.Unreadable, ValidationAttemptClass.DnsAnswer, "the DNS server's answer could not be read")]
    [InlineData(DnsQueryFailure.NotQueryable, ValidationAttemptClass.Other, "a name it leads to is not one a DNS query can ask for")]
    public void A_query_that_got_no_usable_answer_is_classed_and_worded_by_how_and_not_in_the_library_s_words(
        DnsQueryFailure failure,
        ValidationAttemptClass expected,
        string words)
    {
        using ValidationAttemptBudget budget = Budget(new FakeTimeProvider());

        ValidationAttemptEnd ended = budget.Classify(new DnsQueryException(failure, "Connection timed out to 198.51.100.99:53."));

        Assert.Equal(new ValidationAttemptEnd(ValidationAttemptCutOff.None, null, expected, words), ended);
    }

    [Fact]
    public void Anything_else_is_other_in_words_of_its_own()
    {
        using ValidationAttemptBudget budget = Budget(new FakeTimeProvider());

        ValidationAttemptEnd ended = budget.Classify(new InvalidOperationException("Exception from 198.51.100.99"));

        Assert.Equal(new ValidationAttemptEnd(ValidationAttemptCutOff.None, null, ValidationAttemptClass.Other, "the attempt failed"), ended);
    }

    private static void Connected(ValidationAttemptBudget budget)
    {
        budget.Connection.Trying(s_ipv4, null);
        budget.Connection.Made();
    }
}
