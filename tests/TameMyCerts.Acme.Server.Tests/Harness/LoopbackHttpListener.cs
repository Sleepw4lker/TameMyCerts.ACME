using System.Net;
using System.Net.Sockets;
using System.Text;

namespace TameMyCerts.Acme.Server.Tests.Harness;

/// <summary>
/// A Validation Target on one loopback address: answers every HTTP/1.1 request with its own name
/// and keeps the connection open, as a web server with keep-alive does, so that a test can tell
/// which address a fetch reached and whether the client dialled again for it.
/// </summary>
internal sealed class LoopbackHttpListener : IDisposable
{
    private readonly TcpListener _listener;
    private readonly string _name;
    private readonly CancellationTokenSource _stopping = new();
    private readonly List<TcpClient> _clients = [];
    private int _connections;

    private LoopbackHttpListener(TcpListener listener, string name)
    {
        _listener = listener;
        _name = name;
    }

    public IPAddress Address => ((IPEndPoint)_listener.LocalEndpoint).Address;

    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    /// <summary>How many connections this listener has accepted.</summary>
    public int Connections => Volatile.Read(ref _connections);

    /// <summary>Listens on <paramref name="address"/>, on <paramref name="port"/> or, if 0, on a free one.</summary>
    public static LoopbackHttpListener Start(IPAddress address, int port, string name)
    {
        TcpListener listener = new(address, port);
        listener.Start();
        LoopbackHttpListener loopback = new(listener, name);
        _ = loopback.AcceptAsync();

        return loopback;
    }

    /// <summary>
    /// Two listeners on one port, at two loopback addresses: the shape of a name that resolved to
    /// one address when a Validation was judged and to another when the next one was.
    /// </summary>
    public static (LoopbackHttpListener First, LoopbackHttpListener Second) StartPair(
        IPAddress first,
        IPAddress second)
    {
        // The free port the first listener got may be taken at the second address; try again.
        for (int attempt = 0; ; attempt++)
        {
            LoopbackHttpListener one = Start(first, 0, "first");

            try
            {
                return (one, Start(second, one.Port, "second"));
            }
            catch (SocketException) when (attempt < 10)
            {
                one.Dispose();
            }
            catch
            {
                one.Dispose();

                throw;
            }
        }
    }

    public void Dispose()
    {
        _stopping.Cancel();
        _listener.Stop();

        lock (_clients)
        {
            foreach (TcpClient client in _clients)
            {
                client.Dispose();
            }
        }

        _stopping.Dispose();
    }

    private async Task AcceptAsync()
    {
        try
        {
            while (true)
            {
                TcpClient client = await _listener.AcceptTcpClientAsync(_stopping.Token);
                Interlocked.Increment(ref _connections);

                lock (_clients)
                {
                    _clients.Add(client);
                }

                _ = ServeAsync(client);
            }
        }
        catch (Exception exception) when (exception is OperationCanceledException or SocketException or ObjectDisposedException)
        {
            // The listener was stopped.
        }
    }

    private async Task ServeAsync(TcpClient client)
    {
        try
        {
            NetworkStream stream = client.GetStream();
            byte[] buffer = new byte[4096];
            StringBuilder received = new();

            while (true)
            {
                int read = await stream.ReadAsync(buffer, _stopping.Token);

                if (read is 0)
                {
                    return;
                }

                received.Append(Encoding.ASCII.GetString(buffer, 0, read));

                // A GET has no body: every blank line ends one request.
                for (int end = received.ToString().IndexOf("\r\n\r\n", StringComparison.Ordinal);
                    end >= 0;
                    end = received.ToString().IndexOf("\r\n\r\n", StringComparison.Ordinal))
                {
                    received.Remove(0, end + 4);
                    byte[] body = Encoding.ASCII.GetBytes(_name);
                    byte[] head = Encoding.ASCII.GetBytes(
                        $"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {body.Length}\r\n\r\n");
                    await stream.WriteAsync(head, _stopping.Token);
                    await stream.WriteAsync(body, _stopping.Token);
                }
            }
        }
        catch (Exception exception) when (exception is OperationCanceledException or IOException or ObjectDisposedException)
        {
            // The client closed the connection, or the listener was stopped.
        }
    }
}
