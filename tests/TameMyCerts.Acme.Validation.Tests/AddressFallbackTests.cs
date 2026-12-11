using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Time.Testing;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// Which address a connection goes to, and when the next is tried: the first IPv6 address, then
/// the first IPv4 address, as Boulder does it. The connect itself is a fake here, and so is the
/// clock each connection's limit runs on: a limit runs out only when a test moves the clock.
/// </summary>
public sealed class AddressFallbackTests
{
    private static readonly IPAddress s_ipv6 = IPAddress.Parse("2001:db8::10");
    private static readonly IPAddress s_ipv6Second = IPAddress.Parse("2001:db8::11");
    private static readonly IPAddress s_ipv4 = IPAddress.Parse("192.0.2.10");
    private static readonly IPAddress s_ipv4Second = IPAddress.Parse("192.0.2.11");
    private static readonly TimeSpan s_short = TimeSpan.FromMilliseconds(50);

    /// <summary>An attempt's budget on <paramref name="clock"/>, with no limit of its own, giving each connection <paramref name="connectLimit"/>.</summary>
    private static ValidationAttemptBudget Budget(FakeTimeProvider clock, TimeSpan connectLimit, CancellationToken cancellationToken) =>
        new(clock, Timeout.InfiniteTimeSpan, cancellationToken) { ConnectLimit = connectLimit };

    /// <summary>An attempt's budget on a fake clock nobody moves, so that no connection's limit runs out.</summary>
    private static ValidationAttemptBudget Budget(TimeSpan connectLimit, CancellationToken cancellationToken) =>
        Budget(new FakeTimeProvider(), connectLimit, cancellationToken);

    /// <summary>
    /// A connection that never answers: it waits on its token while <paramref name="clock"/> moves on
    /// by <paramref name="limit"/>, and ends when the connection's limit runs out.
    /// </summary>
    private static async Task NeverAnswersAsync(FakeTimeProvider clock, TimeSpan limit, CancellationToken token)
    {
        var waiting = Task.Delay(Timeout.Infinite, token);
        clock.Advance(limit);
        await waiting;
    }

    [Fact]
    public void Connects_to_ten_seconds_at_most_per_address()
    {
        Assert.Equal(TimeSpan.FromSeconds(10), AddressFallback.ConnectTimeout);
    }

    [Fact]
    public void Tries_the_first_IPv6_address_and_then_the_first_IPv4_address_whatever_the_order_given()
    {
        IReadOnlyList<IPAddress> order = AddressFallback.OrderOf([s_ipv4, s_ipv4Second, s_ipv6, s_ipv6Second]);

        Assert.Equal([s_ipv6, s_ipv4], order);
    }

    [Fact]
    public void Tries_only_the_first_address_of_a_family_when_the_target_has_one_family_only()
    {
        Assert.Equal([s_ipv4], AddressFallback.OrderOf([s_ipv4, s_ipv4Second]));
        Assert.Equal([s_ipv6], AddressFallback.OrderOf([s_ipv6, s_ipv6Second]));
    }

    [Fact]
    public async Task A_connection_needs_the_budget_of_its_attempt()
    {
        ArgumentNullException refused = await Assert.ThrowsAsync<ArgumentNullException>(() => AddressFallback.ConnectAsync(
            [s_ipv4],
            (address, _) => Task.FromResult(address.ToString()),
            null!));

        Assert.Equal("budget", refused.ParamName);
    }

    [Fact]
    public async Task Stops_at_the_first_address_that_connects()
    {
        List<IPAddress> tried = [];

        string connected = await AddressFallback.ConnectAsync(
            [s_ipv4, s_ipv6],
            (address, _) => { tried.Add(address); return Task.FromResult(address.ToString()); },
            Budget(s_short, TestContext.Current.CancellationToken));

        Assert.Equal("2001:db8::10", connected);
        Assert.Equal([s_ipv6], tried);
    }

    [Fact]
    public async Task Falls_back_to_the_IPv4_address_when_the_IPv6_address_refuses()
    {
        string connected = await AddressFallback.ConnectAsync(
            [s_ipv6, s_ipv4],
            (address, _) => address.AddressFamily is AddressFamily.InterNetworkV6
                ? throw new SocketException((int)SocketError.ConnectionRefused)
                : Task.FromResult(address.ToString()),
            Budget(s_short, TestContext.Current.CancellationToken));

        Assert.Equal("192.0.2.10", connected);
    }

    [Fact]
    public async Task Does_not_try_a_second_address_of_the_same_family()
    {
        List<IPAddress> tried = [];

        await Assert.ThrowsAsync<AddressConnectException>(() => AddressFallback.ConnectAsync<string>(
            [s_ipv4, s_ipv4Second],
            (address, _) => { tried.Add(address); throw new SocketException((int)SocketError.ConnectionRefused); },
            Budget(s_short, TestContext.Current.CancellationToken)));

        Assert.Equal([s_ipv4], tried);
    }

    [Fact]
    public async Task Names_each_address_tried_and_how_it_failed()
    {
        FakeTimeProvider clock = new();

        AddressConnectException exception = await Assert.ThrowsAsync<AddressConnectException>(() => AddressFallback.ConnectAsync<string>(
            [s_ipv6, s_ipv4],
            async (address, token) =>
            {
                if (address.AddressFamily is AddressFamily.InterNetworkV6)
                {
                    await NeverAnswersAsync(clock, TimeSpan.FromSeconds(0.05), token);
                }

                throw new SocketException((int)SocketError.ConnectionRefused);
            },
            Budget(clock, TimeSpan.FromSeconds(0.05), TestContext.Current.CancellationToken)));

        Assert.Equal(
            "No address could be connected to: 2001:db8::10 timed out after 0.05 seconds; 192.0.2.10 refused the connection.",
            exception.Message);
        Assert.Equal(SocketError.ConnectionRefused, exception.SocketErrorCode);
    }

    [Fact]
    public async Task Names_the_timeout_in_seconds_to_two_decimal_places_at_most()
    {
        FakeTimeProvider clock = new();

        AddressConnectException exception = await Assert.ThrowsAsync<AddressConnectException>(() => AddressFallback.ConnectAsync<string>(
            [s_ipv4],
            async (_, token) =>
            {
                await NeverAnswersAsync(clock, TimeSpan.FromSeconds(0.0625), token);

                throw new InvalidOperationException("must not get past the delay");
            },
            Budget(clock, TimeSpan.FromSeconds(0.0625), TestContext.Current.CancellationToken)));

        Assert.Equal("No address could be connected to: 192.0.2.10 timed out after 0.06 seconds.", exception.Message);
    }

    [Fact]
    public async Task Reports_an_unreachable_address_as_such()
    {
        AddressConnectException exception = await Assert.ThrowsAsync<AddressConnectException>(() => AddressFallback.ConnectAsync<string>(
            [s_ipv6],
            (_, _) => throw new SocketException((int)SocketError.NetworkUnreachable),
            Budget(s_short, TestContext.Current.CancellationToken)));

        Assert.Equal("No address could be connected to: 2001:db8::10 was unreachable.", exception.Message);
    }

    [Fact]
    public async Task Reports_any_other_socket_failure_by_its_error_code_and_not_in_the_platform_s_words()
    {
        // The message reaches a Challenge's error, so it carries no platform text (ADR 0086).
        AddressConnectException exception = await Assert.ThrowsAsync<AddressConnectException>(() => AddressFallback.ConnectAsync<string>(
            [s_ipv4],
            (_, _) => throw new SocketException((int)SocketError.AccessDenied, "Exception from 198.51.100.99"),
            Budget(s_short, TestContext.Current.CancellationToken)));

        Assert.Equal("No address could be connected to: 192.0.2.10 failed (AccessDenied).", exception.Message);
    }

    [Fact]
    public async Task Reports_a_connect_that_was_cancelled_by_neither_timeout_as_a_failure_without_its_words()
    {
        AddressConnectException exception = await Assert.ThrowsAsync<AddressConnectException>(() => AddressFallback.ConnectAsync<string>(
            [s_ipv4],
            (_, _) => throw new OperationCanceledException("Exception from 198.51.100.99"),
            Budget(s_short, TestContext.Current.CancellationToken)));

        Assert.Equal("No address could be connected to: 192.0.2.10 failed.", exception.Message);
    }

    [Fact]
    public async Task Reports_the_timeout_even_when_the_platform_reports_the_cut_off_connect_as_an_aborted_operation()
    {
        FakeTimeProvider clock = new();

        AddressConnectException exception = await Assert.ThrowsAsync<AddressConnectException>(() => AddressFallback.ConnectAsync<string>(
            [s_ipv4],
            async (_, token) =>
            {
                await NeverAnswersAsync(clock, s_short, token).ContinueWith(_ => { }, TaskScheduler.Default);

                throw new SocketException((int)SocketError.OperationAborted);
            },
            Budget(clock, s_short, TestContext.Current.CancellationToken)));

        Assert.Contains("timed out after", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Fails_without_a_connect_when_there_is_no_address_of_either_family()
    {
        AddressConnectException exception = await Assert.ThrowsAsync<AddressConnectException>(() => AddressFallback.ConnectAsync<string>(
            [],
            (_, _) => throw new InvalidOperationException("must not connect"),
            Budget(s_short, TestContext.Current.CancellationToken)));

        Assert.Equal("There is no IPv4 or IPv6 address to connect to.", exception.Message);
    }

    [Fact]
    public async Task Surfaces_the_attempt_s_cancellation_as_cancellation_and_tries_nothing_more()
    {
        // Windows reports a connect cut short by cancellation as an aborted I/O operation.
        using CancellationTokenSource attempt = new();
        List<IPAddress> tried = [];

        await Assert.ThrowsAsync<OperationCanceledException>(() => AddressFallback.ConnectAsync<string>(
            [s_ipv6, s_ipv4],
            (address, _) =>
            {
                tried.Add(address);
                attempt.Cancel();

                throw new SocketException((int)SocketError.OperationAborted);
            },
            Budget(TimeSpan.FromSeconds(30), attempt.Token)));

        Assert.Equal([s_ipv6], tried);
    }
}
