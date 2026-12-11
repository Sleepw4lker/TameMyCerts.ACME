using System.Net;

namespace TameMyCerts.Acme.Validation.Ports;

/// <summary>Where one <c>http-01</c> hop goes: the URL to ask for, and the addresses it may be asked of.</summary>
/// <param name="Url">The URL to fetch, carrying the host name a redirect or an Identifier named.</param>
/// <param name="Addresses">
/// The addresses <see cref="ValidationTargetPolicy"/> permitted for that host, in the order to try
/// them. The connection goes to one of these and nowhere else, so the address that was judged is
/// the address that is dialled and a name cannot resolve differently in between.
/// </param>
/// <param name="Budget">
/// The attempt's budget, whose clock and deadline each connection's limit runs on.
/// </param>
/// <param name="Report">
/// Told which address the connection went to and whether it was made, when given; how the attempt
/// ended is classed by it (<see cref="ValidationAttemptClass"/>).
/// </param>
public sealed record OutboundHttpTarget(
    Uri Url,
    IReadOnlyList<IPAddress> Addresses,
    ValidationAttemptBudget Budget,
    ConnectionReport? Report = null);
