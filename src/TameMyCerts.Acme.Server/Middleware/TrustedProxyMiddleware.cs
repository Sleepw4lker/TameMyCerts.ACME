using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Server.Composition;
using TameMyCerts.Acme.Server.Health;

namespace TameMyCerts.Acme.Server.Middleware;

/// <summary>
/// Works out each request's <see cref="RequestAddresses"/>: through a Trusted Proxy, the Client
/// Address is the last hop of <c>X-Forwarded-For</c>; otherwise it is the connection's own address,
/// whatever the request carries (ADR 0070).
/// </summary>
/// <remarks>
/// <para>
/// Only the last hop counts (a forward limit of one): it is the one the Trusted Proxy wrote, while
/// every hop before it is whatever the client sent. A last hop that is not an address, with or
/// without a port, leaves the connection's address in place. <c>Forwarded</c>,
/// <c>X-Forwarded-Proto</c> and <c>X-Forwarded-Host</c> are never read, from anyone.
/// </para>
/// <para>
/// Sits right under correlation, so that everything that names the caller, the HTTPS refusal
/// included, names the Client Address. The list is read per request, so a reload that passed
/// validation takes effect on the next one (ADR 0059).
/// </para>
/// </remarks>
public sealed class TrustedProxyMiddleware(RequestDelegate next)
{
    /// <summary>The one forwarding header the ACME Server reads, and only from a Trusted Proxy.</summary>
    public const string ForwardedForHeader = "X-Forwarded-For";

    /// <summary>Attributes the request, notes what the readiness warnings watch for, and passes it on.</summary>
    public Task InvokeAsync(HttpContext context, IOptionsMonitor<TrustedProxyOptions> options, TrustedProxyMonitor monitor)
    {
        IPAddress? connection = context.Connection.RemoteIpAddress;
        bool carriesHeader = context.Request.Headers.TryGetValue(ForwardedForHeader, out StringValues forwardedFor);

        context.Features.Set(Attribute(context, connection, carriesHeader, forwardedFor, options.CurrentValue, monitor));

        return next(context);
    }

    private static RequestAddresses Attribute(
        HttpContext context,
        IPAddress? connection,
        bool carriesHeader,
        StringValues forwardedFor,
        TrustedProxyOptions options,
        TrustedProxyMonitor monitor)
    {
        IReadOnlyList<IPNetwork> proxies = TrustedProxyList.Parse(options.TrustedProxies ?? [], TrustedProxyOptions.Setting);

        if (connection is not IPAddress proxy || !proxies.Any(range => range.Contains(ClientAddress.Canonical(proxy))))
        {
            // With no list there is no proxy to have forgotten, and a client that sends the header
            // itself is no misconfiguration of this server.
            if (carriesHeader && proxies.Count is not 0)
            {
                monitor.NoteHeaderFromUnlistedAddress(connection);
            }

            return RequestAddresses.Direct(connection);
        }

        if (!carriesHeader)
        {
            // A load balancer's own probe of the health endpoints carries no header, by design.
            if (!context.Request.Path.StartsWithSegments(HealthEndpoints.BasePath, StringComparison.OrdinalIgnoreCase))
            {
                monitor.NoteTrustedProxyWithoutHeader(proxy);
            }

            return RequestAddresses.Direct(connection);
        }

        if (LastHopOf(forwardedFor) is IPAddress client)
        {
            return new RequestAddresses(connection, proxy, client);
        }

        // A header with nothing readable in it leaves the proxy as the caller, as no header does.
        monitor.NoteTrustedProxyWithoutHeader(proxy);

        return RequestAddresses.Direct(connection);
    }

    /// <summary>
    /// The last hop of the header, across every line it was sent on: an IPv4 address written in
    /// full or an IPv6 one, with a port or without (IIS Application Request Routing adds one), or
    /// null for anything else. An unbracketed IPv6 address followed by a port cannot be told from
    /// an address, and is read as one.
    /// </summary>
    private static IPAddress? LastHopOf(StringValues forwardedFor)
    {
        // Several lines are joined with commas, which is how RFC 9110 section 5.3 combines them.
        string hops = forwardedFor.ToString();
        string lastHop = hops[(hops.LastIndexOf(',') + 1)..].Trim();

        // An IPv4 hop is read only as written in full, as the list is (NetworkRangeList): '10.1',
        // '010.0.0.1' and '0x7f.1' would otherwise be quietly read as three other addresses. Its
        // port, if any, follows the one colon an IPv4 hop can have.
        return IPEndPoint.TryParse(lastHop, out IPEndPoint? endpoint)
            && (endpoint.Address.AddressFamily is not AddressFamily.InterNetwork || NetworkRangeList.IsWrittenInFull(lastHop.Split(':')[0]))
                ? endpoint.Address
                : null;
    }
}
