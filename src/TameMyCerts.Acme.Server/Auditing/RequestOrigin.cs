using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Server.Middleware;

namespace TameMyCerts.Acme.Server.Auditing;

/// <summary>
/// Who asked, as far as ACME lets anyone know: the address the request came from, which is the
/// only record of who asked beyond the Account key, the Trusted Proxy it came through, if any, and
/// the user agent, which names the client.
/// </summary>
/// <param name="SourceAddress">
/// The Client Address (<see cref="RequestAddresses"/>), an IPv4 client's as its IPv4 address however
/// it arrived (<see cref="ClientAddress"/>), or empty when it is not known.
/// </param>
/// <param name="UserAgent">The <c>User-Agent</c> header as sent, or empty when there was none.</param>
/// <param name="ProxyAddress">
/// The address of the Trusted Proxy the request was attributed through, in the same form, or empty
/// when the request was attributed to its connection's own address.
/// </param>
public sealed record RequestOrigin(string SourceAddress, string UserAgent, string ProxyAddress = "")
{
    /// <summary>No request: the way background work describes itself.</summary>
    public static RequestOrigin None { get; } = new(string.Empty, string.Empty);

    /// <summary>The origin of the request being handled.</summary>
    public static RequestOrigin Of(HttpContext context)
    {
        var addresses = RequestAddresses.Of(context);

        return new RequestOrigin(
            ClientAddress.Text(addresses.Client),
            context.Request.Headers.UserAgent.ToString(),
            ClientAddress.Text(addresses.TrustedProxy));
    }
}
