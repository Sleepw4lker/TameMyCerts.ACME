namespace TameMyCerts.Acme.Server.Tests.Harness;

/// <summary>
/// Sends each request's target as the client wrote it alongside the request, for
/// <see cref="RequestTargetStartupFilter"/> to hand to the application as the host's raw target.
/// </summary>
public sealed class RequestTargetHandler : DelegatingHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        // PathAndQuery keeps the escapes the client wrote, which is what a host's raw target holds.
        request.Headers.TryAddWithoutValidation(RequestTargetStartupFilter.HeaderName, request.RequestUri?.PathAndQuery);

        return base.SendAsync(request, cancellationToken);
    }
}
