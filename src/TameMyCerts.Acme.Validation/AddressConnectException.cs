using System.Net.Sockets;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// No address of a Validation Target connected. A <see cref="SocketException"/>, so that it is
/// reported as every other failure to connect is, but with a message naming each address tried and
/// how it failed.
/// </summary>
/// <remarks>
/// The message reaches a Challenge's error, so it is built from fixed words and the addresses of the
/// target the client named, never from the platform's message (ADR 0086).
/// </remarks>
public sealed class AddressConnectException : SocketException
{
    /// <summary>Creates the exception.</summary>
    /// <param name="error">The last failure's socket error.</param>
    /// <param name="reason">Each address tried and how it failed, as a clause with no final full stop.</param>
    public AddressConnectException(SocketError error, string reason)
        : base((int)error)
    {
        Reason = reason;
    }

    /// <summary>Each address tried and how it failed, as a clause with no final full stop.</summary>
    public string Reason { get; }

    /// <inheritdoc/>
    public override string Message => Reason + ".";
}
