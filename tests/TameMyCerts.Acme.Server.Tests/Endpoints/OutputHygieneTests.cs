using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Server.Hosting;
using TameMyCerts.Acme.Server.Middleware;
using TameMyCerts.Acme.Server.Protocol;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// No answer carries a stack frame or the text of an exception, whatever the environment and
/// whatever the protocol trace is set to: a failure above the failure handler is answered the way
/// the failure handler answers one, and a body the trace cannot read is answered the way it is with
/// the trace off (RFC 8555 §6.7).
/// </summary>
public sealed class OutputHygieneTests
{
    private const string NewAccountUrl = "/acme/new-account";

    private const string ExceptionText = "secret detail of the failure";

    /// <summary>
    /// The harness in the Development environment, where the framework puts its developer exception
    /// page in front of the application, with a startup filter of the test's own in front of that.
    /// </summary>
    private static WebApplicationFactory<Program> InDevelopment(AcmeServerHarness harness, Action<HttpContext> arrange) =>
        harness.WithWebHostBuilder(builder => builder
            .UseEnvironment("Development")
            .ConfigureTestServices(services => services.AddSingleton<IStartupFilter>(new ArrangingStartupFilter(arrange))));

    private static AcmeServerHarness Traced() =>
        new AcmeServerHarness()
            .WithSetting("Logging:LogLevel:" + ProtocolTraceMiddleware.Category, "Debug");

    [Theory]
    [InlineData("text/html")]
    [InlineData("application/json")]
    [InlineData(null)]
    public async Task In_Development_a_failure_above_the_failure_handler_is_answered_serverInternal_with_no_stack_frame_or_exception_text(string? accept)
    {
        // The HTTPS check sits above the failure handler and takes the ACME Server's URLs from the
        // request's services: when that fails, the failure is raised above the handler.
        using AcmeServerHarness harness = new();
        await using WebApplicationFactory<Program> factory = InDevelopment(
            harness,
            context => context.RequestServices = new FailingServices(context.RequestServices, typeof(AcmeUrls)));
        using HttpClient client = factory.CreateClient();
        using HttpRequestMessage request = new(HttpMethod.Get, "/acme/directory");

        if (accept is not null)
        {
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(accept));
        }

        using HttpResponseMessage response = await client.SendAsync(request, TestContext.Current.CancellationToken);
        string body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        Assert.Matches(
            """^\{"type":"urn:ietf:params:acme:error:serverInternal","detail":"The ACME Server failed to handle the request, through no fault of the request. Correlation ID [0-9A-Za-z:]+: the ACME Server's Diagnostic Log has the details.","status":500\}$""",
            body);
        Assert.DoesNotContain(ExceptionText, body, StringComparison.Ordinal);
        Assert.DoesNotContain(nameof(InvalidOperationException), body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task In_Development_a_body_over_the_limit_refused_above_the_failure_handler_is_still_a_bare_413()
    {
        using AcmeServerHarness harness = new();
        await using WebApplicationFactory<Program> factory = InDevelopment(
            harness,
            context => context.RequestServices = new FailingServices(
                context.RequestServices,
                typeof(AcmeUrls),
                new BadHttpRequestException("Request body too large.", StatusCodes.Status413PayloadTooLarge)));
        using HttpClient client = factory.CreateClient();

        using HttpResponseMessage response = await client.GetAsync("/acme/directory", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, response.StatusCode);
        Assert.Null(response.Content.Headers.ContentType);
        Assert.Equal(string.Empty, await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task With_the_trace_at_Debug_a_body_over_the_limit_is_still_a_bare_413_with_no_problem_document(bool chunked)
    {
        // The in-memory test host enforces no body limit, so the exception the in-process server
        // throws when a body grows past it is thrown from the request body itself, as the server does.
        using AcmeServerHarness harness = Traced();
        await using WebApplicationFactory<Program> factory = harness.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.AddSingleton<IStartupFilter>(new ArrangingStartupFilter(context =>
            {
                context.Request.Body = new RefusingBody(new BadHttpRequestException("Request body too large.", StatusCodes.Status413PayloadTooLarge));

                if (chunked)
                {
                    context.Request.ContentLength = null;
                    context.Request.Headers.TransferEncoding = "chunked";
                }
            }))));
        using HttpClient client = factory.CreateClient();

        using HttpResponseMessage response = await client.PostAsync(NewAccountUrl, JoseContent(), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, response.StatusCode);
        Assert.Null(response.Content.Headers.ContentType);
        Assert.Equal(string.Empty, await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        Assert.False(response.Headers.Contains("Replay-Nonce"));

        // The trace still shows the exchange, and says why the body is missing from it.
        IReadOnlyList<LogCaptureEntry> trace = [.. harness.Log.Entries.Where(entry => entry.Category == ProtocolTraceMiddleware.Category)];
        Assert.Equal(2, trace.Count);
        Assert.StartsWith("--> POST " + NewAccountUrl + " ", trace[0].Message, StringComparison.Ordinal);
        Assert.EndsWith("<not traced; reading it failed with BadHttpRequestException>", trace[0].Message, StringComparison.Ordinal);
        Assert.StartsWith("<-- 413", trace[1].Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task With_the_trace_at_Debug_a_body_read_that_fails_is_still_the_bare_400_of_a_body_the_client_cut_short()
    {
        using AcmeServerHarness harness = Traced().WithSetting("Logging:LogLevel:Default", "Information");
        await using WebApplicationFactory<Program> factory = harness.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.AddSingleton<IStartupFilter>(new ArrangingStartupFilter(context =>
                context.Request.Body = new RefusingBody(new IOException(ExceptionText))))));
        using HttpClient client = factory.CreateClient();

        using HttpResponseMessage response = await client.PostAsync(NewAccountUrl, JoseContent(), TestContext.Current.CancellationToken);
        string body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Null(response.Content.Headers.ContentType);
        Assert.Equal(string.Empty, body);

        // The failure handler writes one Information line, without the exception it was handed.
        Assert.DoesNotContain(harness.Log.Entries, entry => entry.Level >= Microsoft.Extensions.Logging.LogLevel.Error);
        LogCaptureEntry logged = Assert.Single(
            harness.Log.Entries,
            entry => entry.Category == typeof(UnhandledFailureMiddleware).FullName);
        Assert.Equal(Microsoft.Extensions.Logging.LogLevel.Information, logged.Level);
        Assert.Null(logged.Exception);

        // The trace still shows the exchange, and says why the body is missing from it.
        IReadOnlyList<LogCaptureEntry> trace = [.. harness.Log.Entries.Where(entry => entry.Category == ProtocolTraceMiddleware.Category)];
        Assert.EndsWith("<not traced; reading it failed with IOException>", trace[0].Message, StringComparison.Ordinal);
        Assert.StartsWith("<-- 400", trace[1].Message, StringComparison.Ordinal);
    }

    /// <summary>
    /// The harness as hosting under IIS starts it in Development: the hosting layer captures a
    /// failed pipeline build and would answer every request with its startup error page, which in
    /// Development, or with detailed errors on, carries the exception's text and stack frames. The
    /// capture is set the way the IIS integration sets it, after the command line and the
    /// environment, so that nothing the entry point could set beforehand decides it.
    /// </summary>
    private static WebApplicationFactory<Program> WithPipelineThatFailsToBuild(AcmeServerHarness harness, bool detailedErrors, bool inMiddlewareConstruction) =>
        harness.WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment("Development").UseSetting(WebHostDefaults.CaptureStartupErrorsKey, "true");

            if (detailedErrors)
            {
                builder.UseSetting(WebHostDefaults.DetailedErrorsKey, "true");
            }

            builder.ConfigureTestServices(services => services.AddSingleton<IStartupFilter>(new FailingStartupFilter(inMiddlewareConstruction)));
        });

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public async Task A_request_pipeline_that_fails_to_build_fails_the_start_and_nothing_is_answered_with_the_exception(bool detailedErrors, bool inMiddlewareConstruction)
    {
        using AcmeServerHarness harness = new();
        await using WebApplicationFactory<Program> factory = WithPipelineThatFailsToBuild(harness, detailedErrors, inMiddlewareConstruction);
        string? answered = null;

        Exception? failure = await Record.ExceptionAsync(async () =>
        {
            using HttpClient client = factory.CreateClient();
            using HttpResponseMessage response = await client.GetAsync("/acme/directory", TestContext.Current.CancellationToken);
            answered = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        });

        // A request the host answered would get the hosting layer's startup error page; none is
        // answered, because the start itself fails.
        Assert.DoesNotContain(ExceptionText, answered ?? string.Empty, StringComparison.Ordinal);
        Assert.DoesNotContain(nameof(OutputHygieneTests), answered ?? string.Empty, StringComparison.Ordinal);
        Assert.Null(answered);
        Assert.NotNull(failure);
    }

    [Fact]
    public async Task A_request_pipeline_that_fails_to_build_is_written_to_the_Diagnostic_Log_as_Critical_with_the_exception()
    {
        using AcmeServerHarness harness = new();
        await using WebApplicationFactory<Program> factory = WithPipelineThatFailsToBuild(harness, detailedErrors: false, inMiddlewareConstruction: false);

        Exception failure = Assert.ThrowsAny<Exception>(factory.CreateClient);

        Assert.Equal("The request pipeline could not be built, so the ACME Server does not start. The Diagnostic Log has the details.", failure.Message);
        LogCaptureEntry logged = Assert.Single(
            harness.Log.Entries,
            entry => entry.Category == typeof(PipelineBuildGuard).FullName);
        Assert.Equal(Microsoft.Extensions.Logging.LogLevel.Critical, logged.Level);
        Assert.Contains(ExceptionText, logged.Exception, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_request_that_reaches_a_pipeline_that_failed_to_build_is_answered_a_bare_500()
    {
        // Between the failed build and the host's stop the server may already be listening.
        FakeAdminEventSink adminEvents = new();
        PipelineBuildGuard guard = new(
            new StartupRefusal(
                new AdminEventFloodControl(adminEvents, TimeProvider.System, Microsoft.Extensions.Logging.Abstractions.NullLogger<AdminEventFloodControl>.Instance),
                TimeProvider.System),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<PipelineBuildGuard>.Instance);
        ApplicationBuilder app = new(new ServiceCollection().BuildServiceProvider());
        guard.Configure(_ => throw new InvalidOperationException(ExceptionText))(app);
        DefaultHttpContext context = new();
        context.Response.Body = new MemoryStream();

        await app.Build()(context);

        Assert.Equal(StatusCodes.Status500InternalServerError, context.Response.StatusCode);
        Assert.Equal(0, context.Response.Body.Length);
        Assert.Null(context.Response.ContentType);
        await Assert.ThrowsAsync<InvalidOperationException>(() => guard.StartedAsync(TestContext.Current.CancellationToken));
        AdminEvent refusal = Assert.Single(adminEvents.Of(AdminEvents.ServiceStartRefused));
        Assert.Equal(nameof(StartupRefusalCause.PipelineNotBuilt), refusal.Field(AdminFieldNames.Cause));
        Assert.Equal(ExceptionText, refusal.Field(AdminFieldNames.Reason));
    }

    private static ByteArrayContent JoseContent()
    {
        ByteArrayContent content = new(Encoding.UTF8.GetBytes("{}"));
        content.Headers.ContentType = new MediaTypeHeaderValue("application/jose+json");

        return content;
    }

    /// <summary>Changes every request before the application sees it.</summary>
    private sealed class ArrangingStartupFilter(Action<HttpContext> arrange) : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use((context, pipeline) =>
            {
                arrange(context);

                return pipeline(context);
            });

            next(app);
        };
    }

    /// <summary>
    /// Fails the request pipeline's build: while the startup filters configure it, or when a
    /// middleware is constructed, which happens later, as the pipeline is built from what was
    /// configured.
    /// </summary>
    private sealed class FailingStartupFilter(bool inMiddlewareConstruction) : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            if (!inMiddlewareConstruction)
            {
                throw new InvalidOperationException(ExceptionText);
            }

            app.UseMiddleware<UnconstructibleMiddleware>();
            next(app);
        };
    }

    private sealed class UnconstructibleMiddleware
    {
        public UnconstructibleMiddleware(RequestDelegate next)
        {
            ArgumentNullException.ThrowIfNull(next);

            throw new InvalidOperationException(ExceptionText);
        }

        public Task InvokeAsync(HttpContext context) => throw new NotSupportedException();
    }

    /// <summary>The request's services, except that asking for one type fails.</summary>
    private sealed class FailingServices(IServiceProvider inner, Type failing, Exception? failure = null) : IServiceProvider
    {
        public object? GetService(Type serviceType) =>
            serviceType == failing ? throw failure ?? new InvalidOperationException(ExceptionText) : inner.GetService(serviceType);
    }

    private sealed class RefusingBody(Exception refusal) : Stream
    {
        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => throw refusal;

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => throw refusal;

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
