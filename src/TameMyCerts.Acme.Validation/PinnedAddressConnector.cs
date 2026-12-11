using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Sockets;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// Opens the connection behind an <c>http-01</c> fetch, to an address the request carries rather
/// than to one resolved here.
/// </summary>
/// <remarks>
/// The HTTP stack would otherwise resolve the URL's host itself, which would put the choice of
/// address below the adapter layer and leave a window in which a name resolves to something else
/// than what was judged. <see cref="Http01ChallengeValidator"/> resolves and vets instead, and
/// <see cref="OutboundHttpPolicy.Addresses"/> carries the result to here.
/// </remarks>
[ExcludeFromCodeCoverage(Justification = "Adapter: contains no logic, and is excluded by ADR 0010.")]
public static class PinnedAddressConnector
{
    /// <summary>Connects to the first vetted IPv6 address and then the first IPv4 address, as <see cref="AddressFallback"/> orders them.</summary>
    /// <param name="context">The connection the HTTP stack is asking for.</param>
    /// <param name="cancellationToken">Cancels the connection attempt.</param>
    /// <returns>The stream the HTTP stack speaks over.</returns>
    /// <exception cref="InvalidOperationException">The request carries no vetted address, which the probe always sets.</exception>
    public static async ValueTask<Stream> ConnectAsync(
        SocketsHttpConnectionContext context,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (!context.InitialRequestMessage.Options.TryGetValue(OutboundHttpPolicy.Addresses, out IReadOnlyList<IPAddress>? addresses)
            || addresses.Count is 0)
        {
            throw new InvalidOperationException(
                "An http-01 fetch reached the transport without a vetted address. OutboundHttpProbe sets one.");
        }

        int port = context.DnsEndPoint.Port;
        context.InitialRequestMessage.Options.TryGetValue(OutboundHttpPolicy.Report, out ConnectionReport? report);

        // The attempt's budget, so that each connection's limit runs on the attempt's clock.
        if (!context.InitialRequestMessage.Options.TryGetValue(OutboundHttpPolicy.Budget, out ValidationAttemptBudget? attempt))
        {
            throw new InvalidOperationException(
                "An http-01 fetch reached the transport without its attempt's budget. OutboundHttpProbe sets one.");
        }

        return await AddressFallback
            .ConnectAsync(addresses, (address, token) => ConnectToAsync(address, port, token), attempt, report)
            .ConfigureAwait(false);
    }

    private static async Task<Stream> ConnectToAsync(IPAddress address, int port, CancellationToken cancellationToken)
    {
        Socket socket = new(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };

        try
        {
            await socket.ConnectAsync(address, port, cancellationToken).ConfigureAwait(false);

            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();

            throw;
        }
    }
}
