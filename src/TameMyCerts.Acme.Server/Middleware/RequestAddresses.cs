using System.Net;

namespace TameMyCerts.Acme.Server.Middleware;

/// <summary>
/// The addresses a request is known by: its connection's own, the Trusted Proxy it came through,
/// and its Client Address, which is what rate limits count, Audit Events and the Diagnostic Log
/// record and the <c>TmcAcmeClientIp</c> request attribute carries.
/// </summary>
/// <remarks>
/// Worked out once per request by <see cref="TrustedProxyMiddleware"/>. A request that came through
/// a Trusted Proxy with a readable <c>X-Forwarded-For</c> has the proxy as <see cref="TrustedProxy"/>
/// and the header's last hop as <see cref="Client"/>; every other request has no proxy, and its
/// Client Address is its connection's. The Readiness Endpoint is the one reader that judges
/// <see cref="Connection"/> instead (ADR 0070).
/// </remarks>
/// <param name="Connection">The address of the connection the request arrived on, or none.</param>
/// <param name="TrustedProxy">The Trusted Proxy the request was attributed through, or none.</param>
/// <param name="Client">The Client Address, or none when the connection has no address.</param>
public sealed record RequestAddresses(IPAddress? Connection, IPAddress? TrustedProxy, IPAddress? Client)
{
    /// <summary>A request attributed to its connection's own address, with no proxy.</summary>
    /// <param name="connection">The connection's address, or none.</param>
    public static RequestAddresses Direct(IPAddress? connection) => new(connection, null, connection);

    /// <summary>
    /// The addresses of the request being handled, as <see cref="TrustedProxyMiddleware"/> worked
    /// them out; a request it did not see is attributed to its connection.
    /// </summary>
    /// <param name="context">The request being handled.</param>
    public static RequestAddresses Of(HttpContext context) =>
        context.Features.Get<RequestAddresses>() ?? Direct(context.Connection.RemoteIpAddress);
}
