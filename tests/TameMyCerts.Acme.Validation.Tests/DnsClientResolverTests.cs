using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using DnsClient;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// The real <see cref="DnsClientResolver"/> against a DNS responder over TCP on the loopback
/// interface, for what the adapter translates: a TXT record whose value is split into several
/// character-strings is one value, as RFC 7208 §3.3 joins them and as a DNS administrator must
/// split anything over 255 bytes; the authority bit and the response code that ADR 0007's
/// decisions read; and the question an authoritative server is asked.
/// </summary>
public sealed class DnsClientResolverTests
{
    private const string Name = "_acme-challenge.www.example.test";

    [Theory]
    [InlineData("LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0")]
    [InlineData("LoqXcYV8q5ONbJQxbmR7|SCTNo3tiAXDfowyjxAjEuX0")]
    [InlineData("LoqXcYV8q5||ONbJQxbmR7SCTNo3tiAX|DfowyjxAjEuX0")]
    public async Task Joins_the_strings_of_one_TXT_record_into_one_value(string split)
    {
        // Each | is where one character-string ends and the next begins; || is an empty one.
        string[] strings = split.Split('|');
        using var responder = LoopbackDnsResponder.Start([strings]);

        DnsAnswer answer = await Resolver(responder).QueryAsync(Name, DnsRecordType.Txt, TestContext.Current.CancellationToken);

        DnsRecord record = Assert.Single(answer.Records);
        Assert.Equal(DnsRecordType.Txt, record.Type);
        Assert.Equal(string.Concat(strings), record.Value);
    }

    [Fact]
    public async Task Joins_a_dns_persist_01_record_split_at_255_bytes()
    {
        // A dns-persist-01 record carries an Account URL and can outgrow one character-string.
        string value = "acme.example.test; accounturi=https://acme.example.test/acme/account/" + new string('a', 300);
        string[] strings = [value[..255], value[255..]];
        using var responder = LoopbackDnsResponder.Start([strings]);

        DnsAnswer answer = await Resolver(responder).QueryAsync(Name, DnsRecordType.Txt, TestContext.Current.CancellationToken);

        Assert.Equal(value, Assert.Single(answer.Records).Value);
    }

    [Fact]
    public async Task Keeps_two_TXT_records_two_values()
    {
        // Joining is within one record only: two records at the name are two candidate values.
        using var responder = LoopbackDnsResponder.Start([["first", "-half"], ["second"]]);

        DnsAnswer answer = await Resolver(responder).QueryAsync(Name, DnsRecordType.Txt, TestContext.Current.CancellationToken);

        Assert.Equal(["first-half", "second"], answer.Records.Select(record => record.Value));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Carries_the_authority_bit_over_as_Authoritative(bool authoritative)
    {
        // A caching server's answer has AA clear, and dns-01 must not count it (ADR 0007).
        using var responder = LoopbackDnsResponder.Start([["value"]], authoritative);

        DnsAnswer answer = await AuthoritativeResolver(responder)
            .QueryServerAsync(IPAddress.Loopback, Name, DnsRecordType.Txt, TestContext.Current.CancellationToken);

        Assert.Equal(authoritative, answer.Authoritative);
        Assert.Equal("value", Assert.Single(answer.Records).Value);
    }

    [Theory]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(5)]
    public async Task Carries_a_failing_response_code_over_as_the_ResponseCode_without_throwing(int responseCode)
    {
        // SERVFAIL and REFUSED are DNS errors to Validation, not "no record"; NXDOMAIN is "no record".
        using var responder = LoopbackDnsResponder.Start([], responseCode: responseCode);

        DnsAnswer answer = await AuthoritativeResolver(responder)
            .QueryServerAsync(IPAddress.Loopback, Name, DnsRecordType.Txt, TestContext.Current.CancellationToken);

        Assert.Equal(responseCode, answer.ResponseCode);
        Assert.Empty(answer.Records);
    }

    [Theory]
    [InlineData(DnsRecordType.A, 1)]
    [InlineData(DnsRecordType.Ns, 2)]
    [InlineData(DnsRecordType.Cname, 5)]
    [InlineData(DnsRecordType.Txt, 16)]
    [InlineData(DnsRecordType.Aaaa, 28)]
    public async Task Asks_an_authoritative_server_for_the_name_and_type_without_recursion(DnsRecordType type, int typeCode)
    {
        // Recursion desired would let the server answer from what it cached of another zone.
        using var responder = LoopbackDnsResponder.Start([]);

        _ = await AuthoritativeResolver(responder)
            .QueryServerAsync(IPAddress.Loopback, Name, type, TestContext.Current.CancellationToken);
        LoopbackDnsResponder.Question question = await responder.Received.WaitAsync(TestContext.Current.CancellationToken);

        Assert.False(question.RecursionDesired);
        Assert.Equal(Name, question.Name);
        Assert.Equal(typeCode, question.Type);
    }

    [Theory]
    [InlineData(20)]
    [InlineData(63)]
    public async Task Reports_a_CNAME_target_the_lookup_client_cannot_ask_for_as_a_failed_query(int octets)
    {
        // The reader writes each octet of 0xFF as \255, so a label of twenty such octets is eighty
        // characters long, too long a label for the lookup client to ask for.
        byte[] message =
        [
            0xBE, 0xEF, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
            1, (byte)'a', 0, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, (byte)(octets + 2),
            (byte)octets, .. Enumerable.Repeat((byte)0xFF, octets), 0,
        ];
        string target = AuthoritativeDnsMessage.Answer(message, 0xBEEF).Records.Single().Value.TrimEnd('.');

        Exception? thrown = await Record.ExceptionAsync(() => Resolver(UnusedPort())
            .QueryAsync(target, DnsRecordType.Ns, TestContext.Current.CancellationToken));

        Assert.True(thrown is DnsQueryException, $"{thrown?.GetType().FullName ?? "no exception"}: {thrown?.Message}");
    }

    /// <summary>A port nothing listens on, for a query that must fail before anything is sent.</summary>
    private static int UnusedPort()
    {
        TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();

        return port;
    }

    private static DnsClientResolver Resolver(LoopbackDnsResponder responder) => Resolver(responder.Port);

    private static DnsClientResolver Resolver(int port) => new(new LookupClient(
        new LookupClientOptions(new NameServer(IPAddress.Loopback, port))
        {
            UseCache = false,
            Retries = 0,
            ThrowDnsErrors = false,
            UseTcpOnly = true,
            Timeout = DnsQueryPolicy.QueryTimeout,
        }), TimeProvider.System);

    /// <summary>
    /// The client and the authoritative query options production uses; only the port of the
    /// server asked is the responder's.
    /// </summary>
    private static DnsClientResolver AuthoritativeResolver(LoopbackDnsResponder responder) =>
        new(DnsQueryPolicy.CreateLookupClient(), responder.Port, TimeProvider.System);

    /// <summary>
    /// Answers the first query on one TCP connection with the TXT records it was given, each a list
    /// of character-strings, at the queried name, with the authority bit and the response code it
    /// was given; and keeps the question it was asked. Only as much of DNS as the test needs.
    /// </summary>
    private sealed class LoopbackDnsResponder : IDisposable
    {
        /// <summary>What the client asked: the RD flag of its header, and its question.</summary>
        public sealed record Question(bool RecursionDesired, string Name, int Type);

        private readonly TcpListener _listener;
        private readonly IReadOnlyList<string[]> _records;
        private readonly bool _authoritative;
        private readonly int _responseCode;
        private readonly TaskCompletionSource<Question> _received = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly CancellationTokenSource _stopping = new();

        private LoopbackDnsResponder(TcpListener listener, IReadOnlyList<string[]> records, bool authoritative, int responseCode)
        {
            _listener = listener;
            _records = records;
            _authoritative = authoritative;
            _responseCode = responseCode;
        }

        public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

        public Task<Question> Received => _received.Task;

        public static LoopbackDnsResponder Start(IReadOnlyList<string[]> records, bool authoritative = true, int responseCode = 0)
        {
            // Port 0: each test its own free port, so that tests running in parallel never meet.
            TcpListener listener = new(IPAddress.Loopback, 0);
            listener.Start();
            LoopbackDnsResponder responder = new(listener, records, authoritative, responseCode);
            _ = responder.ServeAsync();

            return responder;
        }

        public void Dispose()
        {
            _stopping.Cancel();
            _listener.Stop();
            _stopping.Dispose();
        }

        private async Task ServeAsync()
        {
            try
            {
                using TcpClient client = await _listener.AcceptTcpClientAsync(_stopping.Token);
                NetworkStream stream = client.GetStream();

                byte[] length = new byte[2];
                await stream.ReadExactlyAsync(length, _stopping.Token);
                byte[] query = new byte[BinaryPrimitives.ReadUInt16BigEndian(length)];
                await stream.ReadExactlyAsync(query, _stopping.Token);

                byte[] response = Answer(query);
                BinaryPrimitives.WriteUInt16BigEndian(length, (ushort)response.Length);
                await stream.WriteAsync(length, _stopping.Token);
                await stream.WriteAsync(response, _stopping.Token);
                await stream.FlushAsync(_stopping.Token);

                // Hold the connection until the client has read the answer and closed it.
                _ = await stream.ReadAsync(new byte[1], _stopping.Token);
            }
            catch (Exception exception) when (exception is OperationCanceledException or IOException or SocketException or ObjectDisposedException)
            {
                // The client closed, or the responder was stopped; the test asserts on the client's side.
                _received.TrySetCanceled();
            }
        }

        private byte[] Answer(byte[] query)
        {
            // The question section: the name's labels up to the root, then type and class.
            int end = 12;

            while (query[end] is not 0)
            {
                end += query[end] + 1;
            }

            _received.TrySetResult(new Question(
                (query[2] & 0x01) is not 0,
                NameOf(query.AsSpan(12, end - 12 + 1)),
                BinaryPrimitives.ReadUInt16BigEndian(query.AsSpan(end + 1, 2))));

            end += 1 + 4;

            // QR, the opcode and RD echoed from the query, and AA as given; then RA clear and the RCODE.
            byte flags = (byte)(0x80 | (query[2] & 0x79) | (_authoritative ? 0x04 : 0x00));
            List<byte> response = [query[0], query[1], flags, (byte)(_responseCode & 0x0F), 0x00, 0x01];
            response.AddRange(BigEndian((ushort)_records.Count));
            response.AddRange([0x00, 0x00, 0x00, 0x00]);
            response.AddRange(query.AsSpan(12, end - 12).ToArray());

            foreach (string[] strings in _records)
            {
                List<byte> data = [];

                foreach (string text in strings)
                {
                    byte[] bytes = Encoding.ASCII.GetBytes(text);
                    data.Add((byte)bytes.Length);
                    data.AddRange(bytes);
                }

                // A pointer to the queried name, TXT, IN, a TTL of 60, and the character-strings.
                response.AddRange([0xC0, 0x0C, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C]);
                response.AddRange(BigEndian((ushort)data.Count));
                response.AddRange(data);
            }

            return [.. response];
        }

        private static string NameOf(ReadOnlySpan<byte> labels)
        {
            List<string> names = [];

            for (int at = 0; labels[at] is not 0; at += labels[at] + 1)
            {
                names.Add(Encoding.ASCII.GetString(labels.Slice(at + 1, labels[at])));
            }

            return string.Join('.', names);
        }

        private static byte[] BigEndian(ushort value)
        {
            byte[] bytes = new byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(bytes, value);

            return bytes;
        }
    }

    public static TheoryData<string, ushort, string> UnreadableAnswers => new()
    {
        { "owner name pointing at itself", 1, "C032 0010 0001 0000003C 0001 00" },
        { "owner names pointing at each other", 1, "C034 C032 0010 0001 0000003C 0001 00" },
        { "owner name pointing past the end", 1, "C0FF 0010 0001 0000003C 0001 00" },
        { "label type 01, reserved", 1, "4161 00 0010 0001 0000003C 0001 00" },
        { "label type 10, reserved", 1, "8161 00 0010 0001 0000003C 0001 00" },
        { "CNAME target pointing at itself", 1, "C00C 0005 0001 0000003C 0002 C03E" },
        { "skipped record running past the end", 1, "C00C 0006 0001 0000003C FFFF 0102" },
        { "more answers announced than sent", 2, "C00C 0010 0001 0000003C 0002 0178" },
    };

    [Theory]
    [MemberData(nameof(UnreadableAnswers))]
    public async Task Reports_an_answer_whose_records_cannot_be_read_as_a_failed_query_from_an_authoritative_server(
        string shape,
        ushort answers,
        string records)
    {
        using var responder = RawDnsResponder.Start(answers, Hex(records));

        Exception? thrown = await Record.ExceptionAsync(() => AuthoritativeResolver(responder.Port)
            .QueryServerAsync(IPAddress.Loopback, Name, DnsRecordType.Txt, TestContext.Current.CancellationToken));

        Assert.True(thrown is DnsQueryException, $"{shape}: {thrown?.GetType().FullName ?? "no exception"}: {thrown?.Message}");
    }

    [Theory]
    [MemberData(nameof(UnreadableAnswers))]
    public async Task Reports_an_answer_from_the_host_s_resolvers_it_cannot_read_as_a_failed_query(
        string shape,
        ushort answers,
        string records)
    {
        // DnsClient.NET throws a DnsResponseParseException, which is no DnsResponseException, for most
        // of them (#1922); one whose owner name points past the end it reads leniently, without one.
        using var responder = RawDnsResponder.Start(answers, Hex(records));

        Exception? thrown = await Record.ExceptionAsync(() => Resolver(responder.Port)
            .QueryAsync(Name, DnsRecordType.Txt, TestContext.Current.CancellationToken));

        Assert.True(thrown is null or DnsQueryException, $"{shape}: {thrown?.GetType().FullName ?? "no exception"}: {thrown?.Message}");
    }

    [Fact]
    public async Task Reports_an_answer_from_the_host_s_resolvers_to_another_query_as_an_unreadable_failed_query()
    {
        // DnsClient.NET throws a DnsXidMismatchException for it, which is no DnsResponseException (#1922).
        using var responder = RawDnsResponder.Start(0, [], answerAnotherQuery: true);

        Exception? thrown = await Record.ExceptionAsync(() => Resolver(responder.Port)
            .QueryAsync(Name, DnsRecordType.Txt, TestContext.Current.CancellationToken));

        DnsQueryException failure = Assert.IsType<DnsQueryException>(thrown);
        Assert.Equal(DnsQueryFailure.Unreadable, failure.Failure);
    }

    private static byte[] Hex(string text) => Convert.FromHexString(text.Replace(" ", string.Empty, StringComparison.Ordinal));

    private static DnsClientResolver AuthoritativeResolver(int port) => new(DnsQueryPolicy.CreateLookupClient(), port, TimeProvider.System);

    /// <summary>
    /// Answers the first query on one TCP connection with the header, the question echoed, and the
    /// record bytes given as they are, announcing <c>answers</c> records; with the ID of another
    /// query when <c>answerAnotherQuery</c> is set.
    /// </summary>
    private sealed class RawDnsResponder : IDisposable
    {
        private readonly TcpListener _listener;
        private readonly ushort _answers;
        private readonly byte[] _records;
        private readonly bool _answerAnotherQuery;
        private readonly CancellationTokenSource _stopping = new();

        private RawDnsResponder(TcpListener listener, ushort answers, byte[] records, bool answerAnotherQuery)
        {
            _answerAnotherQuery = answerAnotherQuery;
            _listener = listener;
            _answers = answers;
            _records = records;
        }

        public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

        public static RawDnsResponder Start(ushort answers, byte[] records, bool answerAnotherQuery = false)
        {
            TcpListener listener = new(IPAddress.Loopback, 0);
            listener.Start();
            RawDnsResponder responder = new(listener, answers, records, answerAnotherQuery);
            _ = responder.ServeAsync();

            return responder;
        }

        public void Dispose()
        {
            _stopping.Cancel();
            _listener.Stop();
            _stopping.Dispose();
        }

        private async Task ServeAsync()
        {
            try
            {
                using TcpClient client = await _listener.AcceptTcpClientAsync(_stopping.Token);
                NetworkStream stream = client.GetStream();

                byte[] length = new byte[2];
                await stream.ReadExactlyAsync(length, _stopping.Token);
                byte[] query = new byte[BinaryPrimitives.ReadUInt16BigEndian(length)];
                await stream.ReadExactlyAsync(query, _stopping.Token);

                int end = 12;

                while (query[end] is not 0)
                {
                    end += query[end] + 1;
                }

                end += 1 + 4;

                byte[] response =
                [
                    query[0], (byte)(_answerAnotherQuery ? query[1] ^ 0xFF : query[1]), (byte)(0x84 | (query[2] & 0x01)), 0x00, 0x00, 0x01,
                    (byte)(_answers >> 8), (byte)_answers, 0x00, 0x00, 0x00, 0x00,
                    .. query.AsSpan(12, end - 12),
                    .. _records,
                ];
                BinaryPrimitives.WriteUInt16BigEndian(length, (ushort)response.Length);
                await stream.WriteAsync(length, _stopping.Token);
                await stream.WriteAsync(response, _stopping.Token);
                await stream.FlushAsync(_stopping.Token);

                _ = await stream.ReadAsync(new byte[1], _stopping.Token);
            }
            catch (Exception exception) when (exception is OperationCanceledException or IOException or SocketException or ObjectDisposedException)
            {
            }
        }
    }
}
