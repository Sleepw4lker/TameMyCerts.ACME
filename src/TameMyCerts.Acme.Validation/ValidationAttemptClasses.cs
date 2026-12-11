using System.Net.Sockets;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// The names <see cref="ValidationAttemptClass"/> is written under, in the Diagnostic Log and in
/// Admin Events, and how a failed connection is classed.
/// </summary>
/// <remarks>
/// How an attempt ended becomes its class in <see cref="ValidationAttemptBudget.Classify"/>, which
/// reads a connection's socket error through <see cref="Of"/>, as <see cref="AddressFallback"/>
/// does for the address it falls back from.
/// </remarks>
public static class ValidationAttemptClasses
{
    /// <summary>
    /// The classes in which no connection to a Connection Target was made because the way there
    /// failed or was barred: nothing came back, no route, a router reporting the host unreachable,
    /// or a refusal. What a firewall that drops or rejects, a broken route or an unreachable
    /// network looks like, and also what a single client's host that is down or not listening
    /// looks like, which is why the egress aggregator counts them across Accounts and networks.
    /// </summary>
    public static IReadOnlySet<ValidationAttemptClass> ConnectFailures { get; } = new HashSet<ValidationAttemptClass>
    {
        ValidationAttemptClass.ConnectTimeout,
        ValidationAttemptClass.NetworkUnreachable,
        ValidationAttemptClass.HostUnreachable,
        ValidationAttemptClass.Refused,
    };

    /// <summary>The classes in which a connection to a Connection Target was made.</summary>
    public static IReadOnlySet<ValidationAttemptClass> Connected { get; } = new HashSet<ValidationAttemptClass>
    {
        ValidationAttemptClass.Success,
        ValidationAttemptClass.Tls,
        ValidationAttemptClass.HttpAnswer,
    };

    /// <summary>The class's name, as the Diagnostic Log and Admin Events write it: <c>connect-timeout</c>.</summary>
    /// <param name="attemptClass">The class.</param>
    public static string ToWireName(this ValidationAttemptClass attemptClass) => attemptClass switch
    {
        ValidationAttemptClass.Success => "success",
        ValidationAttemptClass.ConnectTimeout => "connect-timeout",
        ValidationAttemptClass.NetworkUnreachable => "network-unreachable",
        ValidationAttemptClass.HostUnreachable => "host-unreachable",
        ValidationAttemptClass.Refused => "refused",
        ValidationAttemptClass.Tls => "tls",
        ValidationAttemptClass.HttpAnswer => "http-answer",
        ValidationAttemptClass.DnsNoAnswer => "dns-no-answer",
        ValidationAttemptClass.DnsAnswer => "dns-answer",
        _ => "other",
    };

    /// <summary>
    /// The class of a connection that failed with this socket error: a timeout, an unreachable
    /// network or host, a refusal, or another failure, a name that does not resolve among them.
    /// </summary>
    /// <param name="error">What the platform reported.</param>
    public static ValidationAttemptClass Of(SocketError error) => error switch
    {
        SocketError.TimedOut => ValidationAttemptClass.ConnectTimeout,
        SocketError.NetworkUnreachable => ValidationAttemptClass.NetworkUnreachable,
        SocketError.HostUnreachable => ValidationAttemptClass.HostUnreachable,
        SocketError.ConnectionRefused => ValidationAttemptClass.Refused,
        _ => ValidationAttemptClass.Other,
    };
}
