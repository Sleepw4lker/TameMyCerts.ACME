using Microsoft.Net.Http.Headers;
using TameMyCerts.Acme.Server.Protocol;

namespace TameMyCerts.Acme.Server.Middleware;

/// <summary>
/// Adds <c>Link: &lt;directory&gt;;rel="index"</c> to the response of every ACME resource but the
/// directory (RFC 8555 §7.1), problem documents and rate-limit refusals included.
/// </summary>
/// <remarks>
/// It is a middleware rather than a call in each handler so that no resource, and no refusal
/// raised before a handler runs, can leave it out. The header is added as the response starts and
/// appended to whatever a handler already put under <c>Link</c> (<c>up</c> on a Challenge,
/// <c>terms-of-service</c> on an Account), which is why it does not overwrite.
/// </remarks>
public sealed class IndexLinkMiddleware(RequestDelegate next)
{
    private static readonly PathString s_acmePath = new("/acme");

    private static readonly PathString s_directoryPath = new("/" + AcmeUrls.DirectoryPath);

    /// <summary>Passes the request on, arranging for its response to carry the index link.</summary>
    public Task InvokeAsync(HttpContext context, AcmeUrls urls)
    {
        if (context.Request.Path.StartsWithSegments(s_acmePath) && context.Request.Path != s_directoryPath)
        {
            context.Response.OnStarting(
                static state =>
                {
                    (HttpContext http, string link) = ((HttpContext, string))state;
                    http.Response.Headers.Append(HeaderNames.Link, link);

                    return Task.CompletedTask;
                },
                (context, urls.DirectoryIndexLink));
        }

        return next(context);
    }
}
