using System.Net;

namespace TameMyCerts.Acme.Validation.Ports;

/// <summary>Where a <c>tls-alpn-01</c> handshake goes, and what it says it is for.</summary>
/// <param name="Host">The DNS name or IP address the Identifier named, for the messages a failed attempt reports.</param>
/// <param name="Port">The TCP port: 443 in production, and whatever a loopback listener was given in a test of the adapter.</param>
/// <param name="ServerName">The name sent in the SNI extension: the Identifier, or the reverse mapping of an address (RFC 8738 §6).</param>
/// <param name="Addresses">
/// The addresses <see cref="ValidationTargetPolicy"/> permitted for that host, in the order to try
/// them, so that the address that was judged is the address that is dialled.
/// </param>
/// <param name="Budget">
/// The attempt's budget, whose clock and deadline each connection's limit runs on.
/// </param>
/// <param name="Report">
/// Told which address the connection went to and whether it was made, when given; how the attempt
/// ended is classed by it (<see cref="ValidationAttemptClass"/>).
/// </param>
public sealed record TlsAlpnTarget(
    string Host,
    int Port,
    string ServerName,
    IReadOnlyList<IPAddress> Addresses,
    ValidationAttemptBudget Budget,
    ConnectionReport? Report = null);
