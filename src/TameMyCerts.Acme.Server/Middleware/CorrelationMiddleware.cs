using TameMyCerts.Acme.Domain.Auditing;

namespace TameMyCerts.Acme.Server.Middleware;

/// <summary>
/// Makes the framework's own request identifier the correlation identifier for everything the
/// request writes to either sink. First in the pipeline, so that a rate-limited rejection and
/// the nonce issued for it are correlated too.
/// </summary>
public sealed class CorrelationMiddleware(RequestDelegate next)
{
    /// <summary>Passes the request on with its correlation identifier in force until it completes.</summary>
    public async Task InvokeAsync(HttpContext context, CorrelationContext correlation)
    {
        using (correlation.Begin(context.TraceIdentifier))
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await next(context).ConfigureAwait(false);
        }
    }
}
