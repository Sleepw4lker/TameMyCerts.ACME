using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// What <see cref="AddressFallback"/> tells an attempt's <see cref="ConnectionReport"/>: the address
/// each connection went to, whether it was made, and how the address before it failed; and the
/// names and mappings of the failure classes.
/// </summary>
public sealed class ConnectionReportTests
{
    private static readonly IPAddress s_ipv4 = IPAddress.Parse("192.0.2.10");
    private static readonly IPAddress s_ipv6 = IPAddress.Parse("2001:db8::10");

    /// <summary>An attempt's budget on <paramref name="clock"/>, with no limit of its own, giving each connection <paramref name="connectLimit"/>.</summary>
    private static ValidationAttemptBudget Budget(FakeTimeProvider clock, TimeSpan connectLimit, CancellationToken cancellationToken) =>
        new(clock, Timeout.InfiniteTimeSpan, cancellationToken) { ConnectLimit = connectLimit };

    /// <summary>An attempt's budget on a fake clock nobody moves, so that no connection's limit runs out.</summary>
    private static ValidationAttemptBudget Budget(TimeSpan connectLimit, CancellationToken cancellationToken) =>
        Budget(new FakeTimeProvider(), connectLimit, cancellationToken);

    [Fact]
    public async Task A_connection_made_at_once_has_no_earlier_failure()
    {
        ConnectionReport report = new();

        await AddressFallback.ConnectAsync([s_ipv6, s_ipv4], (_, _) => Task.FromResult(true), Budget(TimeSpan.FromSeconds(1), TestContext.Current.CancellationToken), report);

        Assert.Equal(s_ipv6, report.Address);
        Assert.True(report.Connected);
        Assert.Null(report.EarlierAddressFailure);
    }

    [Theory]
    [InlineData(SocketError.NetworkUnreachable, ValidationAttemptClass.NetworkUnreachable)]
    [InlineData(SocketError.HostUnreachable, ValidationAttemptClass.HostUnreachable)]
    [InlineData(SocketError.ConnectionRefused, ValidationAttemptClass.Refused)]
    public async Task An_IPv4_connection_after_a_failed_IPv6_one_says_how_that_failed(SocketError error, ValidationAttemptClass expected)
    {
        ConnectionReport report = new();

        await AddressFallback.ConnectAsync(
            [s_ipv6, s_ipv4],
            (address, _) => address.AddressFamily is AddressFamily.InterNetworkV6 ? throw new SocketException((int)error) : Task.FromResult(true),
            Budget(TimeSpan.FromSeconds(1), TestContext.Current.CancellationToken),
            report);

        Assert.Equal(s_ipv4, report.Address);
        Assert.True(report.Connected);
        Assert.Equal(expected, report.EarlierAddressFailure);
    }

    [Fact]
    public async Task A_connection_cut_off_by_its_own_timeout_failed_as_a_connect_timeout_whatever_the_platform_reports()
    {
        // Windows reports the cut-off connect as an aborted I/O operation. Each connection waits
        // while the fake clock moves past its limit.
        ConnectionReport report = new();
        FakeTimeProvider clock = new();

        AddressConnectException exception = await Assert.ThrowsAsync<AddressConnectException>(() => AddressFallback.ConnectAsync<bool>(
            [s_ipv6, s_ipv4],
            async (_, token) =>
            {
                Task waiting = Task.Delay(Timeout.Infinite, token).ContinueWith(_ => { }, TaskScheduler.Default);
                clock.Advance(TimeSpan.FromSeconds(0.05));
                await waiting;

                throw new SocketException((int)SocketError.OperationAborted);
            },
            Budget(clock, TimeSpan.FromSeconds(0.05), TestContext.Current.CancellationToken),
            report));

        Assert.Equal(SocketError.TimedOut, exception.SocketErrorCode);
        Assert.Equal(s_ipv4, report.Address);
        Assert.False(report.Connected);
        Assert.Equal(ValidationAttemptClass.ConnectTimeout, report.EarlierAddressFailure);
    }

    [Fact]
    public async Task A_connect_cancelled_by_neither_timeout_failed_as_an_aborted_operation()
    {
        AddressConnectException exception = await Assert.ThrowsAsync<AddressConnectException>(() => AddressFallback.ConnectAsync<bool>(
            [s_ipv4],
            (_, _) => throw new OperationCanceledException(),
            Budget(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken)));

        Assert.Equal(SocketError.OperationAborted, exception.SocketErrorCode);
        Assert.Equal(ValidationAttemptClass.Other, ValidationAttemptClasses.Of(exception.SocketErrorCode));
    }

    [Theory]
    [InlineData(ValidationAttemptClass.Success, "success")]
    [InlineData(ValidationAttemptClass.ConnectTimeout, "connect-timeout")]
    [InlineData(ValidationAttemptClass.NetworkUnreachable, "network-unreachable")]
    [InlineData(ValidationAttemptClass.HostUnreachable, "host-unreachable")]
    [InlineData(ValidationAttemptClass.Refused, "refused")]
    [InlineData(ValidationAttemptClass.Tls, "tls")]
    [InlineData(ValidationAttemptClass.HttpAnswer, "http-answer")]
    [InlineData(ValidationAttemptClass.DnsNoAnswer, "dns-no-answer")]
    [InlineData(ValidationAttemptClass.DnsAnswer, "dns-answer")]
    [InlineData(ValidationAttemptClass.Other, "other")]
    public void Each_class_has_the_name_the_User_Guide_lists(ValidationAttemptClass attemptClass, string name)
    {
        Assert.Equal(name, attemptClass.ToWireName());
    }

    [Fact]
    public void Connect_failures_and_connected_are_the_classes_the_aggregator_counts_as_such()
    {
        Assert.Equal(
            [
                ValidationAttemptClass.ConnectTimeout,
                ValidationAttemptClass.NetworkUnreachable,
                ValidationAttemptClass.HostUnreachable,
                ValidationAttemptClass.Refused,
            ],
            ValidationAttemptClasses.ConnectFailures.Order());
        Assert.Equal(
            [ValidationAttemptClass.Success, ValidationAttemptClass.Tls, ValidationAttemptClass.HttpAnswer],
            ValidationAttemptClasses.Connected.Order());
    }

    [Fact]
    public void A_failure_no_validator_classed_is_other_and_a_success_is_one()
    {
        var failure = ChallengeValidationOutcome.Failure(AcmeProblemTypes.Connection, "detail");

        Assert.Equal(ValidationAttemptClass.Other, failure.Class);
        Assert.Equal(ValidationAttemptClass.Success, ChallengeValidationOutcome.Success.Class);
        Assert.Equal(ValidationAttemptClass.Success, ChallengeValidationOutcome.SuccessUntil(DateTime.UtcNow).Class);
        Assert.Null(failure.Address);
        Assert.Null(failure.EarlierAddressFailure);
        Assert.Null(failure.Zone);
    }

    [Fact]
    public void Classing_an_outcome_keeps_its_error_and_takes_the_connection_from_the_report()
    {
        var failure = ChallengeValidationOutcome.Failure(AcmeProblemTypes.Connection, "detail");

        ChallengeValidationOutcome classed = failure.Classed(ValidationAttemptClass.Refused);

        Assert.Equal(failure.Error, classed.Error);
        Assert.Equal(ValidationAttemptClass.Refused, classed.Class);
        Assert.Null(classed.Address);
    }
}
