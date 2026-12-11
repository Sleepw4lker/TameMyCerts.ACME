namespace TameMyCerts.Acme.Server.Middleware;

/// <summary>
/// Puts the security headers that hold for every response on every response, error responses
/// included: <c>X-Content-Type-Options: nosniff</c>, <c>Referrer-Policy: no-referrer</c> and
/// <c>Cross-Origin-Resource-Policy: same-site</c>, and, on a response whose endpoint set no
/// Content-Security-Policy of its own, <c>default-src 'none'; frame-ancestors 'none'</c>.
/// </summary>
/// <remarks>
/// The headers are set as the response starts, so the HTTPS refusal, the answer to an unhandled
/// failure (which starts again from a cleared response) and the fallback 404 carry them too. The
/// Content-Security-Policy is the one for responses that are not pages: a problem document can
/// echo a request path or a profile name, and while no browser renders <c>application/problem+json</c>
/// as HTML, the policy and <c>nosniff</c> make sure none ever runs anything from it. The pages set
/// their own policy, which allows their stylesheet by hash, and that one is kept. Cache-Control stays
/// with each endpoint: RFC 8555 §7.4.2 lets a certificate response be cached.
/// </remarks>
public sealed class SecurityHeadersMiddleware(RequestDelegate next)
{
    /// <summary>The Content-Security-Policy of every response that is not a page: nothing at all, not even a frame.</summary>
    public const string ContentSecurityPolicy = "default-src 'none'; frame-ancestors 'none'";

    /// <summary>Passes the request on, arranging for its response to carry the headers.</summary>
    public Task InvokeAsync(HttpContext context)
    {
        context.Response.OnStarting(
            static state =>
            {
                IHeaderDictionary headers = ((HttpResponse)state).Headers;
                headers.XContentTypeOptions = "nosniff";
                headers["Referrer-Policy"] = "no-referrer";
                headers["Cross-Origin-Resource-Policy"] = "same-site";

                if (string.IsNullOrEmpty(headers.ContentSecurityPolicy))
                {
                    headers.ContentSecurityPolicy = ContentSecurityPolicy;
                }

                return Task.CompletedTask;
            },
            context.Response);

        return next(context);
    }
}
