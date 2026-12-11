using System.Net;
using System.Net.Sockets;

namespace TameMyCerts.Acme.Validation.Ports;

/// <summary>
/// The port onto name resolution for a Validation Target: the addresses a host name has, as the
/// ACME Server's own host resolves them.
/// </summary>
/// <remarks>
/// Deliberately the platform's resolver and not <see cref="IDnsResolver"/>. That port asks one
/// authoritative name server a question of its own and exists for <c>dns-01</c> (ADR 0007); this
/// one answers "where would a connection to this name go", which is the host's business — its
/// hosts file, its suffix list and its resolution policy included — and is what the HTTP stack and
/// the socket did for themselves before the address became something to decide about.
/// </remarks>
public interface IAddressResolver
{
    /// <summary>Resolves a host name to its addresses, in the order the platform offers them.</summary>
    /// <param name="host">A DNS name, never an address literal: an Identifier that names an address is used as it is.</param>
    /// <param name="cancellationToken">Cancels the lookup.</param>
    /// <returns>The addresses, which may be empty when the name exists with no address of its own.</returns>
    /// <exception cref="SocketException">The name does not resolve.</exception>
    Task<IReadOnlyList<IPAddress>> AddressesOfAsync(string host, CancellationToken cancellationToken);
}
