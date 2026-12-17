using System.Net.Sockets;
using DnsClient;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// How a DNS query that <see cref="DnsClientResolver"/> sent failed: what the platform or DnsClient.NET
/// threw, sorted into the <see cref="DnsQueryFailure"/> a Challenge's error is worded from.
/// </summary>
/// <remarks>
/// Kept above the adapter, which only sends the question and translates the answer, so that the
/// sorting is held to the coverage floor and mutation testing (ADR 0010). The message of what was
/// thrown is kept for the Diagnostic Log only: DnsClient.NET's message for a resolver it could not
/// reach lists the host's resolvers (ADR 0086).
/// </remarks>
internal static class DnsQueryFailures
{
    /// <summary>A failed query to the host's own resolvers: no answer in time, or none at all.</summary>
    /// <param name="exception">What DnsClient.NET threw.</param>
    public static DnsQueryException Of(DnsResponseException exception) => new(
        exception.Code is DnsResponseCode.ConnectionTimeout ? DnsQueryFailure.TimedOut : DnsQueryFailure.Unreachable,
        exception.Message,
        exception);

    /// <summary>
    /// A failed query to the host's own resolvers, as <see cref="Of(DnsResponseException)"/>; or an
    /// answer from them that carries the ID of another query or could not be read, which DnsClient.NET
    /// throws as exceptions of their own (#1922); or <see langword="null"/> for anything else, which is
    /// passed on as it is.
    /// </summary>
    /// <param name="exception">What DnsClient.NET threw.</param>
    public static DnsQueryException? Of(Exception exception) => exception switch
    {
        DnsResponseException response => Of(response),
        DnsXidMismatchException => new DnsQueryException(
            DnsQueryFailure.Unreadable,
            "The resolver's answer carries the ID of another query.",
            exception),
        DnsResponseParseException => new DnsQueryException(
            DnsQueryFailure.Unreadable,
            $"The answer could not be read: {exception.Message}",
            exception),
        _ => null,
    };

    /// <summary>
    /// A failed query to one name server: no answer within <paramref name="queryTimeout"/>, a refused
    /// connection, a connection that could not be made or broke off, or an answer that could not be
    /// read; or <see langword="null"/> for the caller's own cancellation and anything else, which
    /// are passed on as they are.
    /// </summary>
    /// <param name="exception">What the query threw.</param>
    /// <param name="queryTimeout">How long the query had.</param>
    /// <param name="cancellationToken">The caller's token, whose cancellation is not a failed query.</param>
    public static DnsQueryException? Of(Exception exception, TimeSpan queryTimeout, CancellationToken cancellationToken) => exception switch
    {
        OperationCanceledException when !cancellationToken.IsCancellationRequested =>
            new DnsQueryException(DnsQueryFailure.TimedOut, $"No answer within {queryTimeout.TotalSeconds:0} seconds."),
        SocketException { SocketErrorCode: SocketError.ConnectionRefused } =>
            new DnsQueryException(DnsQueryFailure.Refused, exception.Message, exception),
        SocketException or IOException => new DnsQueryException(DnsQueryFailure.Unreachable, exception.Message, exception),
        DnsResponseParseException => new DnsQueryException(
            DnsQueryFailure.Unreadable,
            $"The answer could not be read: {exception.Message}",
            exception),
        _ => null,
    };
}
