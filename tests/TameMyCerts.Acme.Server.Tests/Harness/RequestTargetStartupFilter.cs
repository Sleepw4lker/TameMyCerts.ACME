using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Primitives;

namespace TameMyCerts.Acme.Server.Tests.Harness;

/// <summary>
/// Gives every in-memory request the raw target Kestrel, IIS and HTTP.sys give a real one: the
/// request target as the client sent it, before any decoding. The test server leaves it empty, and
/// has already decoded the path by the time the application sees it, so the target comes from
/// <see cref="RequestTargetHandler"/> on the client side. While
/// <see cref="AcmeServerHarness.WithholdsRequestTarget"/> is set it is left empty, as a host that
/// gives none would leave it.
/// </summary>
public sealed class RequestTargetStartupFilter(AcmeServerHarness harness) : IStartupFilter
{
    /// <summary>The header <see cref="RequestTargetHandler"/> carries the request target in.</summary>
    public const string HeaderName = "X-Test-Request-Target";

    public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
    {
        app.Use(async (context, pipeline) =>
        {
            if (context.Request.Headers.Remove(HeaderName, out StringValues target) && !harness.WithholdsRequestTarget)
            {
                context.Features.GetRequiredFeature<IHttpRequestFeature>().RawTarget = target.ToString();
            }

            await pipeline(context);
        });

        next(app);
    };
}
