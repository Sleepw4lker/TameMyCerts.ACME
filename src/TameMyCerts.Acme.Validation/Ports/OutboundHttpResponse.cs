namespace TameMyCerts.Acme.Validation.Ports;

/// <summary>
/// What an <see cref="IOutboundHttpProbe"/> fetched: one hop, redirects not followed.
/// </summary>
/// <param name="StatusCode">The HTTP status.</param>
/// <param name="Body">The body, within the cap.</param>
/// <param name="Location">The <c>Location</c> header as sent, when there was one; possibly relative.</param>
/// <param name="Oversized">The body went on past the cap, so <paramref name="Body"/> is not all of it.</param>
public sealed record OutboundHttpResponse(int StatusCode, string Body, string? Location = null, bool Oversized = false);
