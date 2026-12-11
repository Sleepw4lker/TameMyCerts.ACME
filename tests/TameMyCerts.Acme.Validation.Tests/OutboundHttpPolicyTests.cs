using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.Extensions.Time.Testing;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// The transport policy behind http-01, asserted where it is decided: thirty seconds per attempt, a
/// body cap, certificate errors ignored, and redirects left to the validator to follow.
/// </summary>
public sealed class OutboundHttpPolicyTests
{
    [Fact]
    public void Times_out_each_attempt_after_thirty_seconds()
    {
        using HttpClient client = new();

        OutboundHttpPolicy.Configure(client, new Version(1, 2, 3, 4));

        Assert.Equal(TimeSpan.FromSeconds(30), client.Timeout);
    }

    [Fact]
    public void Names_the_product_and_its_major_and_minor_version_and_accepts_any_media_type()
    {
        // #1255: a server owner can let the request through a WAF and find it in the logs, and a
        // WAF that refuses a request without Accept (mod_security) lets it through. The version is
        // major.minor only, as Microsoft-CryptoAPI/10.0 is: the request goes to any host an ACME
        // client names, so it tells that host neither the patch, the build nor the commit.
        using HttpClient client = new();

        OutboundHttpPolicy.Configure(client, new Version(1, 2, 3, 4));

        Assert.Equal("TameMyCerts-ACME-Server/1.2", client.DefaultRequestHeaders.UserAgent.ToString());
        Assert.Equal("*/*", client.DefaultRequestHeaders.Accept.ToString());
        Assert.Null(client.DefaultRequestHeaders.Referrer);
    }

    [Fact]
    public void Carries_the_addresses_the_report_and_the_budget_under_names_of_their_own()
    {
        // The options on a request are keyed by name, so two keys of one name would have one
        // overwrite the other on the way to the connector.
        string[] keys = [OutboundHttpPolicy.Addresses.Key, OutboundHttpPolicy.Report.Key, OutboundHttpPolicy.Budget.Key];

        Assert.Equal(keys.Length, keys.Distinct(StringComparer.Ordinal).Count());
    }

    [Fact]
    public async Task Refuses_to_read_no_content()
    {
        await Assert.ThrowsAsync<ArgumentNullException>(
            () => OutboundHttpPolicy.ReadBodyAsync(null!, TestContext.Current.CancellationToken));
    }

    [Theory]
    [InlineData(0, false)]
    [InlineData(4096, false)]
    [InlineData(4097, true)]
    [InlineData(1_000_000, true)]
    public async Task Reads_a_body_up_to_4096_bytes_and_says_when_there_was_more(int length, bool oversized)
    {
        // #60: a body over the cap is an answer, not a transport failure, so it is reported as
        // such rather than thrown.
        using ByteArrayContent content = new(new byte[length]);

        OutboundHttpBody body = await OutboundHttpPolicy.ReadBodyAsync(content, TestContext.Current.CancellationToken);

        Assert.Equal(oversized, body.Oversized);
        Assert.Equal(Math.Min(length, 4096), body.Text.Length);
    }

    [Theory]
    [InlineData("utf-8")]
    [InlineData("utf-16")]
    public async Task Drops_a_byte_order_mark_as_a_file_saved_by_Notepad_has(string encoding)
    {
        var saved = Encoding.GetEncoding(encoding);
        using ByteArrayContent content = new([.. saved.GetPreamble(), .. saved.GetBytes("key-authorization")]);

        OutboundHttpBody body = await OutboundHttpPolicy.ReadBodyAsync(content, TestContext.Current.CancellationToken);

        Assert.Equal("key-authorization", body.Text);
    }

    [Fact]
    public void Leaves_redirects_to_the_validator_which_follows_up_to_ten()
    {
        // The handler would follow a redirect anywhere; where one may lead is policy, and it is
        // decided and tested in the validator.
        using SocketsHttpHandler handler = OutboundHttpPolicy.CreateHandler();

        Assert.False(handler.AllowAutoRedirect);
        Assert.Equal(10, OutboundHttpPolicy.MaximumRedirects);
    }

    [Fact]
    public void Connects_directly_whatever_proxy_the_host_is_configured_with()
    {
        // ADR 0064: a proxy would choose the address, so the one judged would not be the one
        // dialled. HTTP_PROXY and the system proxy settings are not consulted.
        using SocketsHttpHandler handler = OutboundHttpPolicy.CreateHandler();

        Assert.False(handler.UseProxy);
    }

    [Fact]
    public void Bounds_the_response_headers_and_decompresses_nothing()
    {
        // The host that answers is the server owner's choice, or a redirect's: its headers are read
        // up to the platform's 64 KiB and no further, and a compressed body is not inflated past
        // the body cap, which counts the octets on the wire.
        using SocketsHttpHandler handler = OutboundHttpPolicy.CreateHandler();

        Assert.InRange(handler.MaxResponseHeadersLength, 1, 64);
        Assert.Equal(DecompressionMethods.None, handler.AutomaticDecompression);
    }

    [Theory]
    [InlineData(SslPolicyErrors.RemoteCertificateChainErrors)]
    [InlineData(SslPolicyErrors.RemoteCertificateNameMismatch)]
    [InlineData(SslPolicyErrors.RemoteCertificateChainErrors | SslPolicyErrors.RemoteCertificateNameMismatch)]
    public void Ignores_certificate_errors_on_a_redirect_to_HTTPS(SslPolicyErrors errors)
    {
        // The server owner is in the middle of obtaining the certificate that would make the
        // redirect target trustworthy. A hardened web server must not block its own issuance.
        // RFC 8555 §8.3 and Boulder alike: the key authorization is what is checked, not the
        // certificate of whoever served it.
        using SocketsHttpHandler handler = OutboundHttpPolicy.CreateHandler();
        using X509Certificate2 untrusted = X509CertificateLoader.LoadCertificate(SelfSigned());

        Assert.True(handler.SslOptions.RemoteCertificateValidationCallback!(handler, untrusted, null, errors));
    }

    [Fact]
    public void Sends_no_cookies_because_a_probe_has_no_session()
    {
        using SocketsHttpHandler handler = OutboundHttpPolicy.CreateHandler();

        Assert.False(handler.UseCookies);
    }

    [Fact]
    public void Leaves_the_handler_no_name_to_resolve_for_itself()
    {
        // ADR 0044: which address a hop may reach is policy too, so the validator resolves and
        // vets, and the connection goes to what it put on the request. The handler must not get
        // to resolve the URL's host a second time.
        using SocketsHttpHandler handler = OutboundHttpPolicy.CreateHandler();

        Assert.Equal(
            new Func<SocketsHttpConnectionContext, CancellationToken, ValueTask<Stream>>(PinnedAddressConnector.ConnectAsync),
            handler.ConnectCallback);
    }

    [Fact]
    public void Keeps_no_connection_for_a_later_fetch_to_the_same_host()
    {
        // #921: the handler does not call the connector for a pooled connection, so a pooled one
        // would carry the next fetch to the address vetted for the last. A lifetime of zero closes
        // each connection after its request; OutboundHttpTransportTests proves it on a socket.
        using SocketsHttpHandler handler = OutboundHttpPolicy.CreateHandler();

        Assert.Equal(TimeSpan.Zero, handler.PooledConnectionLifetime);
    }

    private static byte[] SelfSigned()
    {
        using var key = ECDsa.Create();
        CertificateRequest request = new("CN=www.example.test", key, HashAlgorithmName.SHA256);
        using X509Certificate2 certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(1));

        return certificate.Export(X509ContentType.Cert);
    }

    [Fact]
    public async Task Stops_reading_a_body_that_trickles_and_stalls_when_the_attempt_is_cancelled()
    {
        FakeTimeProvider clock = new();
        using CancellationTokenSource limit = new(TimeSpan.FromMilliseconds(200), clock);
        using var attempt = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken, limit.Token);
        StallingStream stalling = new("key-"u8.ToArray());
        using StreamContent content = new(stalling);

        Task<OutboundHttpBody> read = OutboundHttpPolicy.ReadBodyAsync(content, attempt.Token);
        await stalling.Stalled.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        clock.Advance(TimeSpan.FromMilliseconds(200));

        Task finished = await Task.WhenAny(read, Task.Delay(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
        Assert.Same(read, finished);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => read);
    }

    private sealed class StallingStream(byte[] first) : Stream
    {
        private readonly TaskCompletionSource _stalled = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _sent;

        /// <summary>Completed once every byte is sent and the stream waits for ever.</summary>
        public Task Stalled => _stalled.Task;

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_sent < first.Length)
            {
                buffer.Span[0] = first[_sent++];

                return 1;
            }

            _stalled.TrySetResult();
            await Task.Delay(Timeout.Infinite, cancellationToken);

            return 0;
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
