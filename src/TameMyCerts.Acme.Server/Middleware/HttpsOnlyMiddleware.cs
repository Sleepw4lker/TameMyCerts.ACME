using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Server.Protocol;

namespace TameMyCerts.Acme.Server.Middleware;

/// <summary>
/// Refuses every request that did not arrive over TLS (RFC 8555 section 6.1: use of HTTPS is
/// REQUIRED), on every endpoint and with no opt-out (ADR 0075). The answer is 403 with the
/// <c>httpsRequired</c> problem document, never a redirect, and carries no <c>Replay-Nonce</c>.
/// Only the connection's own scheme counts: <c>X-Forwarded-Proto</c> and <c>Forwarded</c> are
/// never read, from a Trusted Proxy either, because their sender writes them (ADR 0070, ADR 0075).
/// </summary>
/// <remarks>
/// Sits under the correlation middleware, so that the refusal is correlated, and ahead of the
/// trace, the rate limiter and every endpoint. The refusal is logged here, at Information, and
/// marked as logged, so that an anonymous caller cannot flood the default level.
/// </remarks>
public sealed partial class HttpsOnlyMiddleware(RequestDelegate next, ILogger<HttpsOnlyMiddleware> logger)
{
    /// <summary>Passes a request that arrived over TLS on, and refuses any other.</summary>
    public Task InvokeAsync(HttpContext context, AcmeUrls urls)
    {
        if (context.Request.IsHttps)
        {
            return next(context);
        }

        string caller = CallerName.Of(context);
        Log.Refused(logger, caller);

        return AcmeResults.Problem(new AcmeProblem
        {
            Type = AcmeProblemTypes.HttpsRequired,
            Status = StatusCodes.Status403Forbidden,
            Detail = $"The ACME Server is served over HTTPS only (RFC 8555 section 6.1). Use {urls.Base} instead.",
        }.LoggedAtItsSource()).ExecuteAsync(context);
    }

    private static partial class Log
    {
        [LoggerMessage(Level = LogLevel.Information, Message = "A request from {Caller} did not arrive over HTTPS and is answered 403 httpsRequired.")]
        public static partial void Refused(ILogger logger, string caller);
    }
}
