namespace TameMyCerts.Acme.Server.Middleware;

/// <summary>
/// Answers a HEAD without a body: the handler runs as for GET and sets the status and every header,
/// <c>Content-Length</c> included, and what it writes as the body is dropped (RFC 9110 §9.3.2).
/// </summary>
/// <remarks>
/// Kestrel and IIS drop the body of a HEAD response on their own, but not every server does (the
/// in-memory test server sends it), so the application drops it itself rather than leave the answer
/// to whichever server hosts it. It applies to every HEAD, the refusals and the fallback 404
/// included.
/// </remarks>
public sealed class HeadResponseMiddleware(RequestDelegate next)
{
    /// <summary>Passes the request on, with the body of a HEAD's response going nowhere.</summary>
    public Task InvokeAsync(HttpContext context) =>
        HttpMethods.IsHead(context.Request.Method) ? WithoutBodyAsync(context) : next(context);

    private async Task WithoutBodyAsync(HttpContext context)
    {
        Stream original = context.Response.Body;
        context.Response.Body = Stream.Null;

        try
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await next(context).ConfigureAwait(false);
        }
        finally
        {
            context.Response.Body = original;
        }
    }
}
