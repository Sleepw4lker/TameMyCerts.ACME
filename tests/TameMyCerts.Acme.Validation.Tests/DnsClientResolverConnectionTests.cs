using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// What the real <see cref="DnsClientResolver"/> leaves open after asking an authoritative name
/// server, against a responder on the loopback interface that counts the connections still open
/// on its side. Which servers are asked is chosen by the zone of whoever ordered the certificate,
/// so a connection kept for later would let a zone with many name server addresses hold one open
/// socket, and one port of the host, per address for as long as the process runs.
/// </summary>
public sealed class DnsClientResolverConnectionTests
{
    private const string Name = "_acme-challenge.www.example.test";

    /// <summary>Long enough for a loaded runner; a connection kept in a pool is never closed at all.</summary>
    private static readonly TimeSpan s_closeWait = TimeSpan.FromSeconds(10);

    [Fact]
    public async Task Closes_the_connection_to_an_authoritative_server_once_it_has_answered()
    {
        using var responder = CountingDnsResponder.Start(answer: true);

        DnsAnswer answer = await Resolver(responder).QueryServerAsync(IPAddress.Loopback, Name, DnsRecordType.Txt, TestContext.Current.CancellationToken);

        Assert.True(answer.Authoritative);
        await responder.AllClosed.WaitAsync(s_closeWait, TestContext.Current.CancellationToken);
        Assert.Equal(1, responder.Accepted);
        Assert.Equal(0, responder.Open);
    }

    [Fact]
    public async Task Opens_a_new_connection_for_every_query_rather_than_reusing_one()
    {
        using var responder = CountingDnsResponder.Start(answer: true);
        DnsClientResolver resolver = Resolver(responder);

        _ = await resolver.QueryServerAsync(IPAddress.Loopback, Name, DnsRecordType.Txt, TestContext.Current.CancellationToken);
        await responder.AllClosed.WaitAsync(s_closeWait, TestContext.Current.CancellationToken);
        responder.ExpectMore();
        _ = await resolver.QueryServerAsync(IPAddress.Loopback, Name, DnsRecordType.Txt, TestContext.Current.CancellationToken);

        await responder.AllClosed.WaitAsync(s_closeWait, TestContext.Current.CancellationToken);
        Assert.Equal(2, responder.Accepted);
        Assert.Equal(0, responder.Open);
    }

    [Fact]
    public async Task Closes_the_connection_to_a_server_that_never_answers_when_the_query_times_out()
    {
        // The query's two seconds, not the attempt's thirty: the next server is the retry.
        using var responder = CountingDnsResponder.Start(answer: false);

        DnsQueryException exception = await Assert.ThrowsAsync<DnsQueryException>(() =>
            Resolver(responder).QueryServerAsync(IPAddress.Loopback, Name, DnsRecordType.Txt, TestContext.Current.CancellationToken));

        Assert.Contains("2 seconds", exception.Message, StringComparison.Ordinal);
        await responder.AllClosed.WaitAsync(s_closeWait, TestContext.Current.CancellationToken);
        Assert.Equal(0, responder.Open);
    }

    private static DnsClientResolver Resolver(CountingDnsResponder responder) =>
        new(DnsQueryPolicy.CreateLookupClient(), responder.Port, TimeProvider.System);

    /// <summary>
    /// Answers every query on a connection, authoritatively and with nothing at the name, and keeps
    /// the connection for as long as the client does, as a name server is free to; or, when told
    /// not to answer, reads the query and waits. Counts the connections accepted and still open.
    /// </summary>
    private sealed class CountingDnsResponder : IDisposable
    {
        private readonly TcpListener _listener;
        private readonly bool _answer;
        private readonly CancellationTokenSource _stopping = new();
        private readonly Lock _lock = new();
        private TaskCompletionSource _allClosed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _accepted;
        private int _open;

        private CountingDnsResponder(TcpListener listener, bool answer)
        {
            _listener = listener;
            _answer = answer;
        }

        public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

        public int Accepted => Volatile.Read(ref _accepted);

        public int Open => Volatile.Read(ref _open);

        /// <summary>Completes once at least one connection was accepted and none is open any more.</summary>
        public Task AllClosed
        {
            get
            {
                lock (_lock)
                {
                    return _allClosed.Task;
                }
            }
        }

        public static CountingDnsResponder Start(bool answer)
        {
            // Port 0: each test its own free port, so that tests running in parallel never meet.
            TcpListener listener = new(IPAddress.Loopback, 0);
            listener.Start();
            CountingDnsResponder responder = new(listener, answer);
            _ = responder.AcceptAsync();

            return responder;
        }

        /// <summary>Starts waiting for the next connection to close.</summary>
        public void ExpectMore()
        {
            lock (_lock)
            {
                _allClosed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            }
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
                    Interlocked.Increment(ref _accepted);
                    Interlocked.Increment(ref _open);
                    _ = ServeAsync(client);
                }
            }
            catch (Exception exception) when (exception is OperationCanceledException or SocketException or ObjectDisposedException)
            {
                // The responder was stopped.
            }
        }

        private async Task ServeAsync(TcpClient client)
        {
            try
            {
                using (client)
                {
                    NetworkStream stream = client.GetStream();
                    byte[] length = new byte[2];

                    // Until the client closes: a zero-length read, or a reset.
                    while (await stream.ReadAsync(length, _stopping.Token) is 2)
                    {
                        byte[] query = new byte[BinaryPrimitives.ReadUInt16BigEndian(length)];
                        await stream.ReadExactlyAsync(query, _stopping.Token);

                        if (_answer)
                        {
                            byte[] response = Answer(query);
                            BinaryPrimitives.WriteUInt16BigEndian(length, (ushort)response.Length);
                            await stream.WriteAsync(length, _stopping.Token);
                            await stream.WriteAsync(response, _stopping.Token);
                        }
                    }
                }
            }
            catch (Exception exception) when (exception is OperationCanceledException or IOException or SocketException or ObjectDisposedException)
            {
                // The client reset the connection, or the responder was stopped.
            }
            finally
            {
                if (Interlocked.Decrement(ref _open) is 0)
                {
                    lock (_lock)
                    {
                        _allClosed.TrySetResult();
                    }
                }
            }
        }

        /// <summary>The query sent back as an authoritative NOERROR answer with an empty answer section.</summary>
        private static byte[] Answer(byte[] query)
        {
            byte[] response = [.. query];
            response[2] = 0x84;
            response[3] = 0x00;

            return response;
        }
    }
}
