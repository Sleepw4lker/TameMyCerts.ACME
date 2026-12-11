using TameMyCerts.Acme.Persistence.Stores;

namespace TameMyCerts.Acme.Server.Protocol;

/// <summary>
/// Puts a fresh <c>Replay-Nonce</c> on a response: newNonce's, and a POST's (RFC 8555 §6.5,
/// §7.2), and nothing else's (ADR 0065).
/// </summary>
/// <remarks>
/// Every nonce is a database row, so one is issued only where the protocol needs it, and only at
/// the point where it is known whether the request should get one: in the newNonce handlers once
/// the nonce limit has a permit, and in the JWS reader once it knows whether the POST consumed a
/// nonce. The directory, plain GETs, HEADs of anything but newNonce and a 404 for an unknown path
/// carry none — Boulder does the same, and every client in the interoperability suite
/// takes its first nonce from newNonce when it holds none.
/// </remarks>
public static class ReplayNonce
{
    /// <summary>The response header a nonce travels in (RFC 8555 §6.5.1).</summary>
    public const string HeaderName = "Replay-Nonce";

    /// <summary>Issues a nonce and puts it on the response.</summary>
    /// <param name="context">The request whose response carries the nonce.</param>
    /// <param name="nonces">Where the nonce is saved until it is consumed or expires.</param>
    /// <param name="cancellationToken">Cancels the database write.</param>
    // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
    public static async Task IssueAsync(HttpContext context, NonceStore nonces, CancellationToken cancellationToken) =>
        context.Response.Headers[HeaderName] = await nonces.IssueAsync(cancellationToken).ConfigureAwait(false);
}
