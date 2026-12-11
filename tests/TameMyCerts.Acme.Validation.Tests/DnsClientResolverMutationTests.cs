using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using TameMyCerts.Acme.Tests;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// The real <see cref="DnsClientResolver"/> asking a responder on the loopback interface that
/// answers every query with a mutated answer, as an authoritative name server of whoever ordered
/// the certificate could: a query either returns or fails as a <see cref="DnsQueryException"/>
/// saying the answer was unreadable, never with another exception, and in less than the query's
/// own timeout. The answers are those of <see cref="AuthoritativeDnsMessageMutationTests"/>, fewer
/// of them, each over a connection of its own.
/// </summary>
public sealed class DnsClientResolverMutationTests
{
    private const string Chains = "pointer chains";

    /// <summary>
    /// The resolver's limit for one query here, in place of the product's 2 s: this test looks for an
    /// answer that makes the reader work without end, and on a host whose CPU many test processes share
    /// a pointer chain's answer took longer than 2 s (#1559). Unbounded work still crosses 10 s.
    /// </summary>
    private static readonly TimeSpan s_queryTimeout = TimeSpan.FromSeconds(10);

    public static TheoryData<string> Samples => [.. DnsMessages.SampleNames, Chains];

    [Theory]
    [MemberData(nameof(Samples))]
    public async Task A_mutated_answer_from_an_authoritative_server_is_returned_or_fails_the_query_as_unreadable(string name)
    {
        byte[] sample = DnsMessages.Sample(name is Chains ? "TXT" : name).Message;
        int seed = 11190 + DnsMessages.SampleNames.ToList().IndexOf(name);
        List<Mutation> mutations = name is Chains
            ? [.. DnsMessages.PointerChains().Where((_, index) => index % 2 is 0)]
            : [
                .. Mutator.Bytes(sample, seed, 30),
                .. Mutator.Truncations(sample, 5),
                .. DnsMessages.LengthFields(DnsMessages.Sample(name), seed + 100, 20),
            ];
        using var responder = MutatingDnsResponder.Start();
        DnsClientResolver resolver = new(DnsQueryPolicy.CreateLookupClient(), responder.Port, TimeProvider.System, s_queryTimeout);
        MutationFindings findings = new();

        foreach (Mutation mutation in mutations)
        {
            byte[] mutated = mutation.Apply(sample);
            responder.Next = mutated;

            await findings.CheckAsync(mutation, mutated, async () =>
            {
                var watch = Stopwatch.StartNew();

                try
                {
                    _ = await resolver.QueryServerAsync(IPAddress.Loopback, DnsMessages.QueryName, DnsRecordType.Txt, TestContext.Current.CancellationToken);
                }
                catch (DnsQueryException exception) when (exception.Failure is DnsQueryFailure.Unreadable)
                {
                }

                // The query's own timeout would have ended it as TimedOut, which is a finding above.
                return watch.Elapsed >= s_queryTimeout ? $"took {watch.Elapsed.TotalMilliseconds:0} ms" : null;
            });
        }

        findings.AssertNone(minimum: 25);
    }

    /// <summary>
    /// Answers every query, each on a connection of its own, with the bytes of <see cref="Next"/>
    /// and the query's own ID written over its first two octets, as long as they have two: the
    /// query's ID is random, and an answer with another one is refused before anything else is read.
    /// Each connection ends with a reset once the client has closed it, so that no port is left
    /// waiting and a long run's queries cannot use up the host's ephemeral ports.
    /// </summary>
    private sealed class MutatingDnsResponder : IDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _stopping = new();

        private MutatingDnsResponder(TcpListener listener)
        {
            _listener = listener;
        }

        public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

        /// <summary>The answer to the next query.</summary>
        public byte[] Next { get; set; } = [];

        public static MutatingDnsResponder Start()
        {
            TcpListener listener = new(IPAddress.Loopback, 0);
            listener.Start();
            MutatingDnsResponder responder = new(listener);
            _ = responder.AcceptAsync();

            return responder;
        }

        public void Dispose()
        {
            _stopping.Cancel();
            _listener.Stop();
            _stopping.Dispose();
        }

        private async Task AcceptAsync()
        {
            try
            {
                while (true)
                {
                    TcpClient client = await _listener.AcceptTcpClientAsync(_stopping.Token);
                    _ = ServeAsync(client, Next);
                }
            }
            catch (Exception exception) when (exception is OperationCanceledException or SocketException or ObjectDisposedException)
            {
                // The responder was stopped.
            }
        }

        private async Task ServeAsync(TcpClient client, byte[] answer)
        {
            using (client)
            {
                try
                {
                    NetworkStream stream = client.GetStream();
                    byte[] length = new byte[2];
                    await stream.ReadExactlyAsync(length, _stopping.Token);
                    byte[] query = new byte[BinaryPrimitives.ReadUInt16BigEndian(length)];
                    await stream.ReadExactlyAsync(query, _stopping.Token);

                    byte[] response = (byte[])answer.Clone();

                    if (response.Length >= 2)
                    {
                        response[0] = query[0];
                        response[1] = query[1];
                    }

                    BinaryPrimitives.WriteUInt16BigEndian(length, (ushort)response.Length);
                    await stream.WriteAsync(length, _stopping.Token);
                    await stream.WriteAsync(response, _stopping.Token);
                    await stream.FlushAsync(_stopping.Token);

                    // Hold the connection until the client has read the answer and closed it, then
                    // reset it instead of closing it in turn. The side that closes first keeps its
                    // port in TIME_WAIT for minutes once the other side's FIN arrives, and the client
                    // closes first: a long run's thousands of queries a minute would use up the
                    // ephemeral ports (socket error 10048) before they came free. A reset in place of
                    // that FIN ends the connection on both sides at once. Close(0) resets; disposing
                    // does not, whatever the LingerState, as disposing the stream shuts the socket
                    // down gracefully first.
                    _ = await stream.ReadAsync(new byte[1], _stopping.Token);
                    client.Client.Close(0);
                }
                catch (Exception exception) when (exception is OperationCanceledException or IOException or SocketException or ObjectDisposedException)
                {
                    // The client closed, or the responder was stopped; the test asserts on the client's side.
                }
            }
        }
    }
}
