using System.Net.Sockets;
using DnsClient;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// How a failed DNS query is sorted above the adapter: what the platform or DnsClient.NET threw
/// becomes the <see cref="DnsQueryFailure"/> a Challenge's error is worded from, and its message
/// stays with the exception for the Diagnostic Log.
/// </summary>
public sealed class DnsQueryFailuresTests
{
    private static readonly TimeSpan s_queryTimeout = TimeSpan.FromSeconds(2);

    [Theory]
    [InlineData(DnsResponseCode.ConnectionTimeout, DnsQueryFailure.TimedOut)]
    [InlineData(DnsResponseCode.ServerFailure, DnsQueryFailure.Unreachable)]
    public void A_failed_query_to_the_host_s_resolvers_is_a_timeout_or_unreachable(DnsResponseCode code, DnsQueryFailure expected)
    {
        DnsResponseException thrown = new(code, "Query 1 => example.test IN NS on 198.51.100.99:53 timed out.");

        DnsQueryException failure = DnsQueryFailures.Of(thrown);

        Assert.Equal(expected, failure.Failure);
        Assert.Equal(thrown.Message, failure.Message);
        Assert.Same(thrown, failure.InnerException);
    }

    [Theory]
    [InlineData(DnsResponseCode.ConnectionTimeout, DnsQueryFailure.TimedOut)]
    [InlineData(DnsResponseCode.ServerFailure, DnsQueryFailure.Unreachable)]
    public void A_failed_query_to_the_host_s_resolvers_thrown_as_any_exception_is_sorted_the_same(DnsResponseCode code, DnsQueryFailure expected)
    {
        Exception thrown = new DnsResponseException(code, "Query 1 => example.test IN NS on 198.51.100.99:53 timed out.");

        DnsQueryException? failure = DnsQueryFailures.Of(thrown);

        Assert.NotNull(failure);
        Assert.Equal(expected, failure.Failure);
        Assert.Equal(thrown.Message, failure.Message);
        Assert.Same(thrown, failure.InnerException);
    }

    [Fact]
    public void An_answer_from_the_host_s_resolvers_to_another_query_is_unreadable()
    {
        // DnsClient.NET throws this, which is no DnsResponseException, when the answer's ID is not the
        // query's (#1922).
        DnsXidMismatchException thrown = new(0x1234, 0x4321);

        DnsQueryException? failure = DnsQueryFailures.Of(thrown);

        Assert.NotNull(failure);
        Assert.Equal(DnsQueryFailure.Unreadable, failure.Failure);
        Assert.Equal("The resolver's answer carries the ID of another query.", failure.Message);
        Assert.Same(thrown, failure.InnerException);
    }

    [Fact]
    public void An_answer_from_the_host_s_resolvers_that_cannot_be_parsed_is_unreadable()
    {
        DnsResponseParseException thrown = new("Response parser error, 2 bytes available, tried to read 4 bytes at index 12.");

        DnsQueryException? failure = DnsQueryFailures.Of(thrown);

        Assert.NotNull(failure);
        Assert.Equal(DnsQueryFailure.Unreadable, failure.Failure);
        Assert.Equal($"The answer could not be read: {thrown.Message}", failure.Message);
        Assert.Same(thrown, failure.InnerException);
    }

    [Fact]
    public void Anything_else_from_the_host_s_resolvers_is_passed_on_as_it_is()
    {
        Assert.Null(DnsQueryFailures.Of(new InvalidOperationException()));
    }

    [Fact]
    public void A_query_cancelled_by_its_own_limit_got_no_answer_in_time()
    {
        DnsQueryException? failure = DnsQueryFailures.Of(new TaskCanceledException(), s_queryTimeout, TestContext.Current.CancellationToken);

        Assert.NotNull(failure);
        Assert.Equal(DnsQueryFailure.TimedOut, failure.Failure);
        Assert.Equal("No answer within 2 seconds.", failure.Message);
        Assert.Null(failure.InnerException);
    }

    [Fact]
    public void A_query_the_caller_cancelled_is_no_failed_query()
    {
        using CancellationTokenSource caller = new();
        caller.Cancel();

        Assert.Null(DnsQueryFailures.Of(new OperationCanceledException(caller.Token), s_queryTimeout, caller.Token));
    }

    [Theory]
    [InlineData(SocketError.ConnectionRefused, DnsQueryFailure.Refused)]
    [InlineData(SocketError.HostUnreachable, DnsQueryFailure.Unreachable)]
    [InlineData(SocketError.OperationAborted, DnsQueryFailure.Unreachable)]
    public void A_connection_to_a_name_server_that_failed_is_refused_or_unreachable(SocketError error, DnsQueryFailure expected)
    {
        SocketException thrown = new((int)error);

        DnsQueryException? failure = DnsQueryFailures.Of(thrown, s_queryTimeout, TestContext.Current.CancellationToken);

        Assert.NotNull(failure);
        Assert.Equal(expected, failure.Failure);
        Assert.Equal(thrown.Message, failure.Message);
        Assert.Same(thrown, failure.InnerException);
    }

    [Fact]
    public void A_connection_that_broke_off_is_unreachable()
    {
        IOException thrown = new("Unable to read data from the transport connection.");

        DnsQueryException? failure = DnsQueryFailures.Of(thrown, s_queryTimeout, TestContext.Current.CancellationToken);

        Assert.NotNull(failure);
        Assert.Equal(DnsQueryFailure.Unreachable, failure.Failure);
        Assert.Same(thrown, failure.InnerException);
    }

    [Fact]
    public void An_answer_that_ends_before_what_it_announces_is_unreadable()
    {
        Exception thrown = Assert.IsType<DnsResponseParseException>(Record.Exception(() => AuthoritativeDnsMessage.Answer([0x12, 0x34], 0x1234)));

        DnsQueryException? failure = DnsQueryFailures.Of(thrown, s_queryTimeout, TestContext.Current.CancellationToken);

        Assert.NotNull(failure);
        Assert.Equal(DnsQueryFailure.Unreadable, failure.Failure);
        Assert.Equal($"The answer could not be read: {thrown.Message}", failure.Message);
        Assert.Same(thrown, failure.InnerException);
    }

    [Fact]
    public void Anything_else_is_passed_on_as_it_is()
    {
        Assert.Null(DnsQueryFailures.Of(new InvalidOperationException(), s_queryTimeout, TestContext.Current.CancellationToken));
    }
}
