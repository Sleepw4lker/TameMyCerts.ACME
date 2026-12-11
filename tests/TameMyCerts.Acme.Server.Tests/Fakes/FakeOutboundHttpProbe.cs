using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Server.Tests.Fakes;

/// <summary>
/// Stands in for fetching a Key Authorization from a server owner's host: answers what a test
/// published at a URL, fails the way the transport would where a test says so, and remembers
/// every URL it was asked for.
/// </summary>
public sealed class FakeOutboundHttpProbe : IOutboundHttpProbe
{
    private readonly List<Uri> _requests = [];

    public IDictionary<Uri, OutboundHttpResponse> Responses { get; } = new Dictionary<Uri, OutboundHttpResponse>();

    /// <summary>What the transport throws for a URL: an <see cref="HttpRequestException"/>, or a timeout.</summary>
    public IDictionary<Uri, Exception> Failures { get; } = new Dictionary<Uri, Exception>();

    /// <summary>The text of every exception the transport is told to throw: what no client may read (ADR 0086).</summary>
    public IReadOnlyList<string> TextsNotToDisclose => [.. Failures.Values.Select(failure => failure.Message)];

    public IReadOnlyList<Uri> Requests
    {
        get
        {
            lock (_requests)
            {
                return [.. _requests];
            }
        }
    }

    public Task<OutboundHttpResponse> FetchAsync(OutboundHttpTarget target, CancellationToken cancellationToken)
    {
        Uri uri = target.Url;

        lock (_requests)
        {
            _requests.Add(uri);
        }

        if (Failures.TryGetValue(uri, out Exception? failure))
        {
            return Task.FromException<OutboundHttpResponse>(failure);
        }

        return Task.FromResult(Responses.TryGetValue(uri, out OutboundHttpResponse? response)
            ? response
            : new OutboundHttpResponse(404, string.Empty));
    }
}
