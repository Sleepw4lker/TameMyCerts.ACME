namespace TameMyCerts.Acme.Validation.Ports;

/// <summary>
/// The port onto outbound HTTP, used by <c>http-01</c> Validation to fetch the key authorization a
/// server owner published.
/// </summary>
/// <remarks>
/// One hop: a redirect comes back as a status and a <c>Location</c>, and following it is
/// Validation's decision — which schemes and ports a redirect may lead to is policy, not
/// transport, and so is which addresses may be connected to, which is why the target carries them
/// rather than leaving the host to be resolved down here. Certificate errors ignored, a timeout
/// and a body cap are transport policy configured on the adapter, so that this port stays a plain
/// fetch.
/// </remarks>
public interface IOutboundHttpProbe
{
    /// <summary>Fetches the target's URL with a GET, following no redirect.</summary>
    /// <param name="target">The URL, and the addresses the connection may go to.</param>
    /// <param name="cancellationToken">Cancels the fetch.</param>
    /// <returns>The status, any <c>Location</c>, and the body up to the cap, with whether it went past it.</returns>
    /// <exception cref="HttpRequestException">No connection could be made, or no response headers could be read.</exception>
    /// <exception cref="IOException">The headers were read, but the body ended before its length or could not be read.</exception>
    /// <exception cref="OperationCanceledException">The token was cancelled, or the transport's timeout passed.</exception>
    Task<OutboundHttpResponse> FetchAsync(OutboundHttpTarget target, CancellationToken cancellationToken);
}
