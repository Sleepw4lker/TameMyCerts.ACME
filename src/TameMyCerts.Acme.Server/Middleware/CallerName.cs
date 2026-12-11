using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Server.Auditing;

namespace TameMyCerts.Acme.Server.Middleware;

/// <summary>
/// How the Diagnostic Log names the caller of a request: its Client Address in the form Audit
/// Events record it (<see cref="ClientAddress"/>), followed by the Trusted Proxy it came through,
/// if any, or <c>unknown</c> when the connection has no address.
/// </summary>
public static class CallerName
{
    /// <summary>The name of a caller whose address is not known.</summary>
    public const string Unknown = "unknown";

    /// <summary>The caller of the request being handled.</summary>
    /// <param name="context">The request being handled.</param>
    public static string Of(HttpContext context) => Of(RequestOrigin.Of(context));

    /// <summary>The caller a request's origin names, as <see cref="Of(HttpContext)"/> does.</summary>
    /// <param name="origin">The request's origin.</param>
    public static string Of(RequestOrigin origin)
    {
        string client = origin.SourceAddress.Length == 0 ? Unknown : origin.SourceAddress;

        return origin.ProxyAddress.Length == 0 ? client : $"{client} through Trusted Proxy {origin.ProxyAddress}";
    }
}
