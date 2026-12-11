using System.Diagnostics.CodeAnalysis;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// Fetches one URL over HTTP, one hop, at an address decided above this adapter. Transport policy —
/// certificate errors ignored, timeout, body cap, where the connection goes — is
/// <see cref="OutboundHttpPolicy"/>, applied to the injected <see cref="HttpClient"/>.
/// </summary>
[ExcludeFromCodeCoverage(Justification = "Adapter: contains no logic, and is excluded by ADR 0010.")]
public sealed class OutboundHttpProbe(HttpClient httpClient) : IOutboundHttpProbe
{
    /// <inheritdoc/>
    public async Task<OutboundHttpResponse> FetchAsync(OutboundHttpTarget target, CancellationToken cancellationToken)
    {
        using HttpRequestMessage request = new(HttpMethod.Get, target.Url);
        request.Options.Set(OutboundHttpPolicy.Addresses, target.Addresses);

        if (target.Report is not null)
        {
            request.Options.Set(OutboundHttpPolicy.Report, target.Report);
        }

        request.Options.Set(OutboundHttpPolicy.Budget, target.Budget);

        using HttpResponseMessage response = await httpClient
            .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);

        OutboundHttpBody body = await OutboundHttpPolicy
            .ReadBodyAsync(response.Content, cancellationToken)
            .ConfigureAwait(false);

        return new OutboundHttpResponse(
            (int)response.StatusCode,
            body.Text,
            response.Headers.Location?.OriginalString,
            body.Oversized);
    }
}
