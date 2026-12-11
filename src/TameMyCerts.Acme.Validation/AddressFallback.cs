using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// Which of a Validation Target's vetted addresses a connection goes to, and in what order, as
/// Boulder does it: the first IPv6 address, and if it does not connect, for whatever reason and
/// a timeout included, the first IPv4 address (ADR 0044).
/// </summary>
/// <remarks>
/// Kept above the adapters, which only connect to the one address they are handed, so that the
/// order and the fallback are asserted with fakes. A target with addresses of one family only is
/// tried at its first address of that family; further addresses are not tried. Each connection has
/// its own timeout, shorter than the attempt, because a host that silently drops packets would
/// otherwise use up the whole attempt on the first address (Boulder's <c>singleDialTimeout</c>).
/// </remarks>
public static class AddressFallback
{
    /// <summary>Per connection. The attempt (<see cref="OutboundHttpPolicy.Timeout"/>) has room for two.</summary>
    public static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(10);

    /// <summary>The families a connection tries, in the order it tries them.</summary>
    private static readonly AddressFamily[] s_familyOrder = [AddressFamily.InterNetworkV6, AddressFamily.InterNetwork];

    /// <summary>The addresses to try, in order: the first IPv6 address, then the first IPv4 address.</summary>
    /// <param name="addresses">The vetted addresses, in the order the platform gave them.</param>
    /// <returns>At most two addresses, one per family.</returns>
    public static IReadOnlyList<IPAddress> OrderOf(IReadOnlyList<IPAddress> addresses) =>
    [
        .. s_familyOrder
            .Select(family => addresses.FirstOrDefault(address => address.AddressFamily == family))
            .OfType<IPAddress>(),
    ];

    /// <summary>Connects to the addresses in <see cref="OrderOf"/>, stopping at the first that connects.</summary>
    /// <typeparam name="T">What a connection yields: a socket, a stream.</typeparam>
    /// <param name="addresses">The vetted addresses.</param>
    /// <param name="connect">Connects to one address; cancelled when its own limit runs out.</param>
    /// <param name="budget">
    /// The attempt's budget: each connection is one of its steps, with
    /// <see cref="ValidationAttemptBudget.ConnectLimit"/> as its limit.
    /// </param>
    /// <param name="report">Told which address each connection goes to and whether it was made, when given.</param>
    /// <returns>The connection.</returns>
    /// <exception cref="AddressConnectException">No address connected; the message names each and how it failed, in fixed words.</exception>
    /// <exception cref="OperationCanceledException">The attempt's token was cancelled.</exception>
    public static async Task<T> ConnectAsync<T>(
        IReadOnlyList<IPAddress> addresses,
        Func<IPAddress, CancellationToken, Task<T>> connect,
        ValidationAttemptBudget budget,
        ConnectionReport? report = null)
    {
        ArgumentNullException.ThrowIfNull(budget);

        IReadOnlyList<IPAddress> order = OrderOf(addresses);

        if (order.Count is 0)
        {
            throw new AddressConnectException(SocketError.AddressNotAvailable, "There is no IPv4 or IPv6 address to connect to");
        }

        List<string> failures = [];
        SocketError last = SocketError.SocketError;
        ValidationAttemptClass? earlierFailure = null;

        foreach (IPAddress address in order)
        {
            CancellationToken single = budget.Step(ValidationStep.Connect, budget.ConnectLimit);
            report?.Trying(address, earlierFailure);

            try
            {
                // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
                T connection = await connect(address, single).ConfigureAwait(false);
                report?.Made();

                return connection;
            }
            catch (Exception exception) when (exception is OperationCanceledException or SocketException)
            {
                // Windows reports a connect cut short by cancellation as an aborted I/O operation, so
                // which token ended it, not which exception, says whether it timed out.
                budget.Token.ThrowIfCancellationRequested();

                // Which token ended it says the same of the error the attempt's failure class is read
                // from: the platform's aborted operation is this connection's own timeout.
                last = single.IsCancellationRequested
                    ? SocketError.TimedOut
                    : exception is SocketException socket ? socket.SocketErrorCode : SocketError.OperationAborted;
                earlierFailure = ValidationAttemptClasses.Of(last);

                failures.Add($"{address} {Describe(exception, single.IsCancellationRequested, budget.ConnectLimit)}");
            }
        }

        throw new AddressConnectException(
            last,
            $"No address could be connected to: {string.Join("; ", failures)}");
    }

    private static string Describe(Exception exception, bool timedOut, TimeSpan connectTimeout) => exception switch
    {
        _ when timedOut => $"timed out after {connectTimeout.TotalSeconds.ToString("0.##", CultureInfo.InvariantCulture)} seconds",
        SocketException { SocketErrorCode: SocketError.ConnectionRefused } => "refused the connection",
        SocketException { SocketErrorCode: SocketError.HostUnreachable or SocketError.NetworkUnreachable }
            => "was unreachable",
        // The platform's message is not passed on: this one reaches a Challenge's error (ADR 0086).
        SocketException socket => $"failed ({socket.SocketErrorCode})",
        _ => "failed",
    };
}
