using System.Net.Sockets;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// What a Challenge's error says of a connection that failed: fixed words per failure class, read
/// from the socket error code (ADR 0086).
/// </summary>
/// <remarks>
/// The platform's message is localized, differs between operating systems, and may name more than
/// the client's own target, so it goes to the Diagnostic Log with the exception and nowhere else.
/// The one message passed on is <see cref="AddressFallback"/>'s, which is built from fixed words and
/// the vetted addresses of the target the client named.
/// </remarks>
internal static class SocketFailure
{
    /// <summary>The failure in a clause with no final full stop, worded for the client's operator.</summary>
    /// <param name="exception">What the platform threw.</param>
    public static string Describe(SocketException exception) => exception switch
    {
        AddressConnectException fallback => fallback.Reason,
        { SocketErrorCode: SocketError.ConnectionRefused } => "the connection was refused",
        { SocketErrorCode: SocketError.TimedOut } => "the connection timed out",
        { SocketErrorCode: SocketError.HostUnreachable or SocketError.NetworkUnreachable } => "the host was unreachable",
        { SocketErrorCode: SocketError.HostNotFound or SocketError.NoData } => "the host name does not resolve",
        _ => $"the connection failed ({exception.SocketErrorCode})",
    };
}
