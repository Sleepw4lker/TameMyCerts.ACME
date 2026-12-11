using System.Security.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Connections.Features;
using Microsoft.AspNetCore.Hosting;
using TameMyCerts.Acme.Server.Tests.Fakes;

namespace TameMyCerts.Acme.Server.Tests.Harness;

/// <summary>
/// Gives every in-memory request the client address the harness currently says it comes from, and
/// the identity it says the site authenticated. The test server has no connection to take an
/// address from, rate limits are per address, and the readiness report is served by address. The
/// identity is there to show it is not served by identity. The TLS protocol, when a test names one,
/// is reported as the connection's handshake, which the test server has none of. The
/// <c>X-Forwarded-For</c>, when a test names one, is the header a reverse proxy in front would set.
/// </summary>
public sealed class RemoteAddressStartupFilter(AcmeServerHarness harness) : IStartupFilter
{
    public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
    {
        app.Use(async (context, pipeline) =>
        {
            context.Connection.RemoteIpAddress = harness.RemoteIpAddress;
            context.Request.Scheme = harness.RequestScheme;

            if (harness.TlsProtocol is SslProtocols protocol)
            {
                context.Features.Set<ITlsHandshakeFeature>(new FakeTlsHandshakeFeature(protocol));
            }

            if (harness.ForwardedFor is string[] forwardedFor)
            {
                context.Request.Headers["X-Forwarded-For"] = forwardedFor;
            }

            if (harness.AuthenticatedCaller is not null)
            {
                context.User = harness.AuthenticatedCaller;
            }

            await pipeline(context);
        });

        next(app);
    };
}
