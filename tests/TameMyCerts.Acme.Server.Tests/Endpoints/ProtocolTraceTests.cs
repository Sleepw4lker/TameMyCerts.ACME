using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Server.Middleware;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// The Debug-level trace of what clients send and get, and the one promise both sinks make:
/// no nonce, key authorization or connection string ever reaches either of them.
/// </summary>
public sealed class ProtocolTraceTests
{
    private const string DnsName = "www.example.test";

    private static AcmeServerHarness Harness(bool trace) =>
        new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer"))
            .WithSetting("Logging:LogLevel:Default", trace ? "Debug" : "Warning")
            .WithSetting("Logging:LogLevel:" + ProtocolTraceMiddleware.Category, trace ? "Debug" : "Information");

    private static IReadOnlyList<LogCaptureEntry> TraceOf(AcmeServerHarness harness) =>
        [.. harness.Log.Entries.Where(entry => entry.Category == ProtocolTraceMiddleware.Category)];

    [Fact]
    public async Task The_trace_is_off_unless_its_category_is_raised_to_Debug()
    {
        using AcmeServerHarness harness = Harness(trace: false);
        using AcmeTestClient client = new(harness);

        await client.RegisterAsync(TestContext.Current.CancellationToken);

        Assert.Empty(TraceOf(harness));
    }

    [Fact]
    public async Task The_trace_shows_the_request_and_response_as_they_were_with_the_nonce_redacted()
    {
        using AcmeServerHarness harness = Harness(trace: true);
        using AcmeTestClient client = new(harness);

        string nonce = await client.NewNonceAsync(TestContext.Current.CancellationToken);
        AcmeResponse registered = await client.RegisterAsync(TestContext.Current.CancellationToken);

        // The registration fetches a nonce of its own first: three exchanges, six entries.
        IReadOnlyList<LogCaptureEntry> trace = TraceOf(harness);
        Assert.Equal(6, trace.Count);
        Assert.StartsWith("--> HEAD /acme/new-nonce ", trace[0].Message);
        Assert.StartsWith("<-- 200", trace[1].Message);
        Assert.Contains("Replay-Nonce: <nonce redacted; " + nonce.Length + " chars>", trace[1].Message);
        Assert.StartsWith("--> POST /acme/new-account ", trace[4].Message);
        Assert.Contains("Content-Type: application/jose+json", trace[4].Message);
        Assert.Contains("\"protected\":<", trace[4].Message);
        Assert.Contains("decoded: {\"alg\":\"ES256\",\"nonce\":\"<nonce redacted;", trace[4].Message);
        Assert.Contains("\"signature\":\"", trace[4].Message);
        Assert.StartsWith("<-- 201", trace[5].Message);
        Assert.Contains("Location: " + registered.Location, trace[5].Message);
        Assert.EndsWith(registered.Body, trace[5].Message);
        Assert.All(trace, entry => Assert.DoesNotContain(nonce, entry.Rendered));
    }

    [Fact]
    public async Task A_blank_line_parts_the_headers_from_the_body_in_both_directions()
    {
        using AcmeServerHarness harness = Harness(trace: true);
        using AcmeTestClient client = new(harness);

        AcmeResponse registered = await client.RegisterAsync(TestContext.Current.CancellationToken);

        IReadOnlyList<LogCaptureEntry> trace = TraceOf(harness);
        string request = trace[^2].Message;
        string response = trace[^1].Message;
        Assert.StartsWith("--> POST /acme/new-account ", request);
        Assert.Contains(Environment.NewLine + Environment.NewLine + "{", request, StringComparison.Ordinal);
        Assert.StartsWith("<-- 201", response);
        Assert.EndsWith(Environment.NewLine + Environment.NewLine + registered.Body, response, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_response_stream_is_handed_back_even_when_the_pipeline_below_throws()
    {
        LogCapture log = new();
        using ILoggerFactory factory = LoggerFactory.Create(builder => builder.AddProvider(log).SetMinimumLevel(LogLevel.Debug));
        ProtocolTraceMiddleware middleware = new(_ => throw new InvalidOperationException("below"), factory);
        DefaultHttpContext context = new();
        using MemoryStream original = new();
        context.Response.Body = original;

        await Assert.ThrowsAsync<InvalidOperationException>(() => middleware.InvokeAsync(context));

        Assert.Same(original, context.Response.Body);
        Assert.StartsWith("--> ", Assert.Single(log.Entries).Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_body_the_trace_could_not_read_reaches_the_request_as_a_read_only_stream_that_fails_the_same_way()
    {
        LogCapture log = new();
        using ILoggerFactory factory = LoggerFactory.Create(builder => builder.AddProvider(log).SetMinimumLevel(LogLevel.Debug));
        Stream? handedOn = null;
        ProtocolTraceMiddleware middleware = new(
            context =>
            {
                handedOn = context.Request.Body;

                return Task.CompletedTask;
            },
            factory);
        DefaultHttpContext context = new();
        MemoryStream closed = new([1, 2, 3]);
        closed.Dispose();
        context.Request.Body = closed;

        await middleware.InvokeAsync(context);

        Assert.NotNull(handedOn);
        Assert.True(handedOn.CanRead);
        Assert.False(handedOn.CanSeek);
        Assert.False(handedOn.CanWrite);
        Assert.Throws<ObjectDisposedException>(() => handedOn.ReadByte());
        Assert.EndsWith("<not traced; reading it failed with ObjectDisposedException>", log.Entries[0].Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(new byte[] { 0xEF, 0xBB, 0xBF, (byte)'a', (byte)'b', (byte)'c' }, 4)]
    [InlineData(new byte[] { 0xFF, (byte)'a', (byte)'b' }, 3)]
    public async Task A_body_is_traced_as_the_bytes_came_neither_a_byte_order_mark_dropped_nor_a_byte_that_is_not_UTF_8_failing_the_request(
        byte[] body,
        int chars)
    {
        // A byte order mark counts as the character it is, and a byte that is not UTF-8 as one
        // replacement character: the trace does not normalise what a client sent.
        using AcmeServerHarness harness = Harness(trace: true);
        using HttpClient client = harness.CreateClient();
        using ByteArrayContent content = new(body);
        content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/jose+json");

        using HttpResponseMessage answer = await client.PostAsync(
            AcmeServerHarness.BaseUrl + "/acme/new-account",
            content,
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, answer.StatusCode);
        LogCaptureEntry request = Assert.Single(TraceOf(harness), entry => entry.Message.StartsWith("--> POST /acme/new-account ", StringComparison.Ordinal));
        Assert.EndsWith($"<{chars} chars; not JSON, not shown>", request.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_contact_address_reaches_neither_sink_in_the_clear_or_as_the_base64url_the_client_sent()
    {
        using AcmeServerHarness harness = Harness(trace: true);
        using AcmeTestClient client = new(harness);
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        string address = "mailto:secret-contact@example.test";
        string registration = $$"""{"termsOfServiceAgreed":true,"contact":["{{address}}"]}""";
        string update = $$"""{"contact":["{{address}}","mailto:other-secret@example.test"]}""";

        await client.RegisterAsync(cancellationToken, registration);
        await client.PostAsync(client.AccountUrl!, update, cancellationToken);
        harness.Dispose();

        IReadOnlyList<string> logged = [.. harness.Log.Entries.Select(entry => entry.Rendered)];
        IReadOnlyList<string> audited = [.. harness.AuditSink.Written.SelectMany(auditEvent => auditEvent.Fields.Select(field => field.Value))];
        string[] secrets =
        [
            "secret-contact",
            "other-secret",
            Base64Url.EncodeToString(Encoding.UTF8.GetBytes(registration)),
            Base64Url.EncodeToString(Encoding.UTF8.GetBytes(update)),
            Base64Url.EncodeToString(Encoding.UTF8.GetBytes(address)),
        ];

        foreach (string secret in secrets)
        {
            Assert.DoesNotContain(logged, line => line.Contains(secret, StringComparison.Ordinal));
            Assert.DoesNotContain(audited, value => value.Contains(secret, StringComparison.Ordinal));
        }

        IReadOnlyList<LogCaptureEntry> trace = TraceOf(harness);
        Assert.Contains(trace, entry => entry.Message.Contains("{\"termsOfServiceAgreed\":true,\"contact\":<contact redacted; 1 entries>}", StringComparison.Ordinal));
        Assert.Contains(trace, entry => entry.Message.Contains("{\"contact\":<contact redacted; 2 entries>}", StringComparison.Ordinal));
    }

    [Fact]
    public async Task No_nonce_key_authorization_or_connection_string_reaches_either_sink_even_with_everything_at_Debug()
    {
        // Every kind of request a client makes, including one that fails with a badNonce whose
        // problem detail echoes the nonce, with every category at Debug so that the trace and
        // every other line are on. Then every nonce the ACME Server ever handed out is looked for.
        using AcmeServerHarness harness = Harness(trace: true);
        using AcmeTestClient client = new(harness);
        using var rolledKey = AcmeSigningKey.Es256();
        using ECDsa certificateKey = CertificateSigningRequests.NewKey();
        List<string> nonces = [];
        List<string> keyAuthorizations = [];
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;

        void Collect(AcmeResponse response)
        {
            if (response.ReplayNonce is string nonce)
            {
                nonces.Add(nonce);
            }
        }

        nonces.Add(await client.NewNonceAsync(cancellationToken));
        Collect(await client.RegisterAsync(cancellationToken, """{"contact":["mailto:admin@example.test"]}"""));
        AcmeChallenge challenge = await client.StartHttpChallengeAsync(DnsName, cancellationToken);
        keyAuthorizations.Add(client.KeyAuthorizationFor(challenge.Token));
        client.PublishHttpResponse(harness, DnsName, challenge);
        await harness.RunBackgroundCycleAsync(cancellationToken);
        AcmeResponse order = await client.PostAsync(challenge.OrderUrl!, "", cancellationToken);
        Collect(order);
        Collect(await client.FinalizeAsync(order, CertificateSigningRequests.WithoutSubject(certificateKey, DnsName), cancellationToken));
        X509Certificate2 certificate = Assert.Single(harness.CertificationAuthorityClient.Issued);
        Collect(await client.PostAsync(await client.CertificateUrlAsync(cancellationToken), "", cancellationToken));
        Collect(await client.RollKeyAsync(rolledKey, cancellationToken));
        using AcmeTestClient rolled = client.WithKey(harness, rolledKey);
        Collect(await rolled.PostAsync(
            AcmeServerHarness.BaseUrl + "/acme/revoke-cert",
            $$"""{"certificate":"{{Base64Url.EncodeToString(certificate.RawData)}}","reason":1}""",
            cancellationToken));
        string stale = await rolled.NewNonceAsync(cancellationToken);
        nonces.Add(stale);
        AcmeResponse badNonce = await rolled.PostAsync(
            rolled.AccountUrl!,
            "",
            cancellationToken,
            request => request.Nonce = "Replayed-" + stale);
        nonces.Add("Replayed-" + stale);
        Collect(badNonce);
        Collect(await rolled.PostAsync(rolled.AccountUrl!, """{"status":"deactivated"}""", cancellationToken));
        harness.Dispose();

        Assert.Equal(HttpStatusCode.BadRequest, badNonce.StatusCode);
        Assert.Contains("badNonce", badNonce.Body);
        Assert.True(nonces.Count >= 10);
        Assert.NotEmpty(TraceOf(harness));
        IReadOnlyList<string> logged = [.. harness.Log.Entries.Select(entry => entry.Rendered)];
        IReadOnlyList<string> audited = [.. harness.AuditSink.Written.SelectMany(auditEvent => auditEvent.Fields.Select(field => field.Value))];

        foreach (string secret in nonces.Concat(keyAuthorizations).Append("Integrated Security=true"))
        {
            Assert.DoesNotContain(logged, line => line.Contains(secret, StringComparison.Ordinal));
            Assert.DoesNotContain(audited, value => value.Contains(secret, StringComparison.Ordinal));
        }
    }
}
