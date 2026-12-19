using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Net;
using System.Reflection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Ports;
using TameMyCerts.Acme.Persistence.SqlServer;
using TameMyCerts.Acme.Server.Middleware;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// A failure nothing handled is logged and answered with a problem document, not a bare 500
/// (RFC 8555 §6.7): <c>serverInternal</c>, 500 for a fault and 503 with <c>Retry-After</c> for a
/// database that cannot be reached or is busy, never carrying the exception's text and always naming the
/// correlation identifier the Diagnostic Log carries. The detail of the transient answers,
/// <c>databaseFull</c> excepted (it has none, by design), is the same wherever it is given.
/// </summary>
public sealed class UnhandledFailureTests
{
    private const string NewNonceUrl = "/acme/new-nonce";

    private static async Task<HttpContext> RunAsync(RequestDelegate next, Action<HttpContext>? arrange = null)
    {
        DefaultHttpContext context = new()
        {
            TraceIdentifier = "0HNTEST:00000001",
            RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider(),
        };
        context.Response.Body = new MemoryStream();
        arrange?.Invoke(context);

        await new UnhandledFailureMiddleware(next, NullLogger<UnhandledFailureMiddleware>.Instance).InvokeAsync(context);

        return context;
    }

    private static string BodyOf(HttpContext context)
    {
        context.Response.Body.Position = 0;

        return new StreamReader(context.Response.Body).ReadToEnd();
    }

    /// <summary>A SqlException with the number given: the type has no public constructor.</summary>
    private static SqlException SqlFailure(int number)
    {
        ConstructorInfo errorConstructor = typeof(SqlError)
            .GetConstructors(BindingFlags.Instance | BindingFlags.NonPublic)
            .OrderByDescending(constructor => constructor.GetParameters().Length)
            .First();
        object?[] errorArguments = [.. errorConstructor.GetParameters().Select(parameter => ArgumentFor(parameter, number))];
        var error = (SqlError)errorConstructor.Invoke(errorArguments);

        ConstructorInfo collectionConstructor = typeof(SqlErrorCollection).GetConstructors(BindingFlags.Instance | BindingFlags.NonPublic).Single();
        var collection = (SqlErrorCollection)collectionConstructor.Invoke(null);
        typeof(SqlErrorCollection).GetMethod("Add", BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(collection, [error]);

        MethodInfo create = typeof(SqlException)
            .GetMethods(BindingFlags.Static | BindingFlags.NonPublic)
            .Where(method => method.Name == "CreateException" && method.GetParameters().Length == 2)
            .First(method => method.GetParameters()[0].ParameterType == typeof(SqlErrorCollection) && method.GetParameters()[1].ParameterType == typeof(string));

        return (SqlException)create.Invoke(null, [collection, "17.0.0"])!;
    }

    private static object? ArgumentFor(ParameterInfo parameter, int number)
    {
        if (parameter.ParameterType == typeof(int))
        {
            return parameter.Name is "infoNumber" ? number : 0;
        }

        if (parameter.ParameterType == typeof(string))
        {
            return "a failure";
        }

        if (parameter.ParameterType == typeof(byte))
        {
            return (byte)0;
        }

        return parameter.ParameterType.IsValueType ? Activator.CreateInstance(parameter.ParameterType) : null;
    }

    [Fact]
    public async Task A_database_that_cannot_be_reached_is_a_503_with_Retry_After_and_no_exception_text()
    {
        using AcmeServerHarness harness = new AcmeServerHarness().WithUnreachableDatabase();
        using HttpClient client = harness.CreateClient();

        using HttpResponseMessage response = await client.GetAsync(NewNonceUrl, TestContext.Current.CancellationToken);
        string body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal("60", Assert.Single(response.Headers.GetValues("Retry-After")));
        Assert.Matches(
            """^\{"type":"urn:ietf:params:acme:error:serverInternal","detail":"The ACME Server's database cannot be reached. Correlation ID [0-9A-Za-z:]+: the ACME Server's Diagnostic Log has the details. Retry after 60 seconds.","status":503\}$""",
            body);
        Assert.DoesNotContain("127.0.0.1", body, StringComparison.Ordinal);
        Assert.DoesNotContain("SqlException", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_exception_is_logged_with_the_text_the_answer_leaves_out()
    {
        using AcmeServerHarness harness = new AcmeServerHarness().WithUnreachableDatabase();
        using HttpClient client = harness.CreateClient();

        using HttpResponseMessage response = await client.GetAsync(NewNonceUrl, TestContext.Current.CancellationToken);
        string body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);

        LogCaptureEntry logged = Assert.Single(
            harness.Log.Entries,
            entry => entry.Category == typeof(UnhandledFailureMiddleware).FullName && entry.Level is LogLevel.Error);
        Assert.Contains("SqlException", logged.Exception, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Any_other_failure_is_a_500_serverInternal_naming_the_correlation_identifier_and_nothing_of_the_exception()
    {
        HttpContext context = await RunAsync(_ => throw new InvalidOperationException("secret detail of the failure"));

        Assert.Equal(StatusCodes.Status500InternalServerError, context.Response.StatusCode);
        Assert.Equal("application/problem+json", context.Response.ContentType);
        Assert.False(context.Response.Headers.ContainsKey("Retry-After"));
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:serverInternal","detail":"The ACME Server failed to handle the request, through no fault of the request. Correlation ID 0HNTEST:00000001: the ACME Server's Diagnostic Log has the details.","status":500}""",
            BodyOf(context));
    }

    [Fact]
    public async Task What_the_failed_request_had_already_set_on_the_response_is_not_sent_with_the_problem()
    {
        HttpContext context = await RunAsync(
            async http =>
            {
                http.Response.Headers["X-Partial"] = "yes";
                http.Response.ContentType = "text/plain";
                await http.Response.WriteAsync("half an answer");

                throw new InvalidOperationException("failed after writing");
            });

        Assert.False(context.Response.Headers.ContainsKey("X-Partial"));
        Assert.DoesNotContain("half an answer", BodyOf(context), StringComparison.Ordinal);
        Assert.Equal(StatusCodes.Status500InternalServerError, context.Response.StatusCode);
    }

    [Theory]
    [InlineData(53)]
    [InlineData(-1)]
    [InlineData(10061)]
    [InlineData(4060)]
    [InlineData(40613)]
    public async Task A_SQL_Server_that_could_not_be_reached_is_recognised_wherever_it_sits_in_the_exception(int number)
    {
        SqlException sql = SqlFailure(number);

        HttpContext wrapped = await RunAsync(_ => throw new InvalidOperationException("outer", new InvalidOperationException("middle", sql)));
        HttpContext aggregated = await RunAsync(_ => throw new AggregateException(new ArgumentException("unrelated"), sql));

        Assert.Equal(StatusCodes.Status503ServiceUnavailable, wrapped.Response.StatusCode);
        Assert.Equal("60", wrapped.Response.Headers.RetryAfter.ToString());
        Assert.Equal(StatusCodes.Status503ServiceUnavailable, aggregated.Response.StatusCode);
    }

    [Theory]
    [InlineData(2627)]
    [InlineData(2601)]
    [InlineData(547)]
    public async Task A_SQL_Server_that_answered_with_an_error_of_its_own_is_a_500_and_a_defect(int number)
    {
        // A constraint violation is a fault; it is neither the database being away nor busy.
        (HttpContext context, DatabaseServices database) = await RunWithDatabaseServicesAsync(_ => throw SqlFailure(number));

        Assert.Equal(StatusCodes.Status500InternalServerError, context.Response.StatusCode);
        Assert.False(context.Response.Headers.ContainsKey("Retry-After"));
        AdminEvent defect = Assert.Single(database.Sink.Of(AdminEvents.UnhandledExceptionsThrown));
        Assert.Equal("Microsoft.Data.SqlClient.SqlException", defect.Field(AdminFieldNames.ExceptionType));
    }

    /// <summary>What SqlClient throws when no pooled connection came free within the connect timeout.</summary>
    private static InvalidOperationException PoolTimeout() => new(
        "Timeout expired.  The timeout period elapsed prior to obtaining a connection from the pool.  " +
        "This may have occurred because all pooled connections were in use and max pool size was reached.");

    public static TheoryData<string> BusyFailures => ["1205", "1222", "-2", "pool"];

    private static InvalidOperationException BusyFailure(string kind) =>
        kind is "pool" ? PoolTimeout() : new InvalidOperationException("outer", SqlFailure(int.Parse(kind, CultureInfo.InvariantCulture)));

    /// <summary>
    /// The services the answer reaches for, as the ACME Server registers them: the defect reporter
    /// and the busy monitor, in front of a fake Admin channel, on a clock the test moves.
    /// </summary>
    private sealed class DatabaseServices
    {
        public FakeAdminEventSink Sink { get; } = new();

        public FakeTimeProvider Clock { get; } = new(new DateTimeOffset(2026, 12, 5, 8, 0, 0, TimeSpan.Zero));

        public ServiceProvider Provider { get; }

        public DatabaseServices()
        {
            ServiceCollection services = new();
            services.AddLogging();
            services.AddSingleton<TimeProvider>(Clock);
            services.AddSingleton<IAdminEventSink>(Sink);
            services.AddSingleton<AdminEventFloodControl>();
            services.AddSingleton<CorrelationContext>();
            services.AddSingleton<AdminConditionTrackers>();
            services.AddSingleton<UnhandledExceptionReporter>();
            services.AddSingleton(provider => new DatabaseBusyMonitor(
                provider.GetRequiredService<AdminConditionTrackers>(),
                provider.GetRequiredService<CorrelationContext>(),
                DatabaseFailure.BusyReason));
            Provider = services.BuildServiceProvider();
        }
    }

    private static async Task<(HttpContext Context, DatabaseServices Database)> RunWithDatabaseServicesAsync(RequestDelegate next, DatabaseServices? database = null)
    {
        database ??= new DatabaseServices();
        DefaultHttpContext context = new()
        {
            TraceIdentifier = "0HNTEST:00000004",
            RequestServices = database.Provider,
        };
        context.Response.Body = new MemoryStream();

        await new UnhandledFailureMiddleware(next, NullLogger<UnhandledFailureMiddleware>.Instance).InvokeAsync(context);

        return (context, database);
    }

    [Theory]
    [MemberData(nameof(BusyFailures))]
    public async Task A_busy_database_is_a_503_with_Retry_After_saying_so_and_no_defect(string kind)
    {
        (HttpContext context, DatabaseServices database) = await RunWithDatabaseServicesAsync(_ => throw BusyFailure(kind));

        Assert.Equal(StatusCodes.Status503ServiceUnavailable, context.Response.StatusCode);
        Assert.Equal("60", context.Response.Headers.RetryAfter.ToString());
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:serverInternal","detail":"The ACME Server's database is busy. Correlation ID 0HNTEST:00000004: the ACME Server's Diagnostic Log has the details. Retry after 60 seconds.","status":503}""",
            BodyOf(context));
        Assert.Empty(database.Sink.Written);
    }

    [Fact]
    public async Task A_busy_database_is_logged_as_a_warning_with_what_made_it_busy()
    {
        LogCapture log = new();
        using ILoggerFactory factory = LoggerFactory.Create(builder => builder.AddProvider(log));
        DatabaseServices database = new();
        DefaultHttpContext context = new() { RequestServices = database.Provider };
        context.Response.Body = new MemoryStream();

        await new UnhandledFailureMiddleware(_ => throw SqlFailure(1205), factory.CreateLogger<UnhandledFailureMiddleware>()).InvokeAsync(context);

        LogCaptureEntry logged = Assert.Single(log.Entries);
        Assert.Equal(LogLevel.Warning, logged.Level);
        Assert.Equal(
            "A request failed because the database is busy (chosen as a deadlock victim (SQL Server error 1205)), and is answered 503 serverInternal.",
            logged.Message);
        Assert.Contains("SqlException", logged.Exception, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Requests_failing_on_a_busy_database_for_minutes_raise_Admin_Event_6206()
    {
        DatabaseServices database = new();

        for (int minute = 0; minute <= 2; minute++)
        {
            await RunWithDatabaseServicesAsync(_ => throw SqlFailure(1222), database);
            database.Clock.Advance(TimeSpan.FromMinutes(1));
        }

        AdminEvent busy = Assert.Single(database.Sink.Written);
        Assert.Equal(AdminEvents.DatabaseBusy.Id, busy.Id);
        Assert.Equal("3", busy.Field(AdminFieldNames.Occurrences));
    }

    [Fact]
    public async Task A_busy_database_is_answered_the_same_without_the_monitor()
    {
        // NoDeveloperExceptionPage answers failures above the request's services as well.
        HttpContext context = await RunAsync(_ => throw SqlFailure(1205));

        Assert.Equal(StatusCodes.Status503ServiceUnavailable, context.Response.StatusCode);
    }

    private static async Task<(HttpContext Context, LogCapture Log)> RunLoggedAsync(RequestDelegate next, Action<HttpContext>? arrange = null)
    {
        LogCapture log = new();
        using ILoggerFactory factory = LoggerFactory.Create(builder => builder.AddProvider(log));
        DefaultHttpContext context = new()
        {
            TraceIdentifier = "0HNTEST:00000003",
            RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider(),
        };
        context.Response.Body = new MemoryStream();
        arrange?.Invoke(context);

        await new UnhandledFailureMiddleware(next, factory.CreateLogger<UnhandledFailureMiddleware>()).InvokeAsync(context);

        return (context, log);
    }

    /// <summary>One Information line naming the exception's type and nothing more of it: no Error, no stack trace.</summary>
    private static LogCaptureEntry AssertOneInformationLine(LogCapture log, Exception failure)
    {
        LogCaptureEntry logged = Assert.Single(log.Entries);
        Assert.Equal(LogLevel.Information, logged.Level);
        Assert.Null(logged.Exception);
        Assert.Contains($"({failure.GetType().Name})", logged.Message, StringComparison.Ordinal);

        return logged;
    }

    /// <summary>A handler that reads the request body, as the JWS request reader does.</summary>
    private static async Task ReadBodyAsync(HttpContext context)
    {
        using StreamReader reader = new(context.Request.Body);
        await reader.ReadToEndAsync(context.RequestAborted);
    }

    public static TheoryData<string> AbortedFailures => ["cancelled", "io", "other"];

    private static Exception AbortedFailure(string kind) => kind switch
    {
        "cancelled" => new OperationCanceledException(),
        "io" => new IOException("The connection was reset."),
        _ => new InvalidOperationException("What a handler throws once its client is gone."),
    };

    [Theory]
    [MemberData(nameof(AbortedFailures))]
    public async Task A_client_that_went_away_is_not_answered_and_not_a_failure_whatever_was_thrown(string kind)
    {
        using CancellationTokenSource aborted = new();
        await aborted.CancelAsync();
        Exception failure = AbortedFailure(kind);

        (HttpContext context, LogCapture log) = await RunLoggedAsync(
            _ => throw failure,
            http => http.RequestAborted = aborted.Token);

        Assert.Equal(StatusCodes.Status200OK, context.Response.StatusCode);
        Assert.Equal(string.Empty, BodyOf(context));
        LogCaptureEntry logged = AssertOneInformationLine(log, failure);
        Assert.Equal($"A request from unknown was cut short by the client ({failure.GetType().Name}) and is not answered.", logged.Message);
    }

    [Fact]
    public async Task A_client_that_went_away_after_the_response_started_is_not_rethrown()
    {
        using CancellationTokenSource aborted = new();
        await aborted.CancelAsync();
        OperationCanceledException failure = new();

        (_, LogCapture log) = await RunLoggedAsync(
            _ => throw failure,
            http =>
            {
                http.RequestAborted = aborted.Token;
                http.Features.Set<IHttpResponseFeature>(new StartedResponseFeature());
            });

        AssertOneInformationLine(log, failure);
    }

    public static TheoryData<string> BodyFailures => ["reset", "io", "bad request"];

    private static IOException BodyFailure(string kind) => kind switch
    {
        "reset" => new Microsoft.AspNetCore.Connections.ConnectionResetException("The client has disconnected"),
        "io" => new IOException("The connection failed."),
        _ => new BadHttpRequestException("Unexpected end of request content.", StatusCodes.Status400BadRequest),
    };

    [Theory]
    [MemberData(nameof(BodyFailures))]
    public async Task A_body_that_could_not_be_read_is_a_bare_400_and_an_Information_line(string kind)
    {
        Exception failure = BodyFailure(kind);
        Stream refusing = new RefusingBody(failure);

        (HttpContext context, LogCapture log) = await RunLoggedAsync(
            async http =>
            {
                // What a handler had set before it read the body goes with the answer it never gave.
                http.Response.Headers["Replay-Nonce"] = "set-before-the-body-was-read";
                await ReadBodyAsync(http);
            },
            http =>
            {
                http.Request.Body = refusing;
                http.Connection.RemoteIpAddress = System.Net.IPAddress.Parse("198.51.100.7");
            });

        Assert.Equal(StatusCodes.Status400BadRequest, context.Response.StatusCode);
        Assert.Null(context.Response.ContentType);
        Assert.Equal(string.Empty, BodyOf(context));
        Assert.False(context.Response.Headers.ContainsKey("Replay-Nonce"));
        LogCaptureEntry logged = AssertOneInformationLine(log, failure);
        Assert.Equal(
            $"The body of a request from 198.51.100.7 could not be read ({failure.GetType().Name}), and the request is answered 400 Bad Request.",
            logged.Message);

        // The request leaves with the body it came with.
        Assert.Same(refusing, context.Request.Body);
    }

    [Fact]
    public async Task A_body_read_synchronously_is_classified_the_same()
    {
        IOException failure = new("The connection failed.");

        (HttpContext context, LogCapture log) = await RunLoggedAsync(
            http =>
            {
                using StreamReader reader = new(http.Request.Body);
                _ = reader.ReadToEnd();

                return Task.CompletedTask;
            },
            http => http.Request.Body = new RefusingBody(failure));

        Assert.Equal(StatusCodes.Status400BadRequest, context.Response.StatusCode);
        AssertOneInformationLine(log, failure);
    }

    [Fact]
    [SuppressMessage("Performance", "CA1835:Prefer the 'Memory'-based overloads for 'ReadAsync' and 'WriteAsync'", Justification = "The array overload is the one under test.")]
    public async Task A_body_read_through_the_array_overload_is_classified_the_same()
    {
        IOException failure = new("The connection failed.");

        (HttpContext context, LogCapture log) = await RunLoggedAsync(
            async http => _ = await http.Request.Body.ReadAsync(new byte[16], 0, 16, http.RequestAborted),
            http => http.Request.Body = new RefusingBody(failure));

        Assert.Equal(StatusCodes.Status400BadRequest, context.Response.StatusCode);
        AssertOneInformationLine(log, failure);
    }

    [Fact]
    public async Task A_body_that_reads_is_passed_through_unchanged()
    {
        string read = string.Empty;
        (bool CanRead, bool CanSeek, bool CanWrite) seen = default;

        (HttpContext context, LogCapture log) = await RunLoggedAsync(
            async http =>
            {
                seen = (http.Request.Body.CanRead, http.Request.Body.CanSeek, http.Request.Body.CanWrite);
                using StreamReader reader = new(http.Request.Body);
                read = await reader.ReadToEndAsync(http.RequestAborted);
                http.Response.StatusCode = StatusCodes.Status201Created;
            },
            http => http.Request.Body = new MemoryStream("{\"protected\":\"x\"}"u8.ToArray()));

        // Read forward only, as a request body is, whatever the stream underneath could do.
        Assert.Equal((true, false, false), seen);
        Assert.Equal("{\"protected\":\"x\"}", read);
        Assert.Equal(StatusCodes.Status201Created, context.Response.StatusCode);
        Assert.Empty(log.Entries);
    }

    [Fact]
    public async Task A_body_that_could_not_be_read_after_the_response_started_is_not_rethrown()
    {
        IOException failure = new("The connection failed.");

        (_, LogCapture log) = await RunLoggedAsync(
            ReadBodyAsync,
            http =>
            {
                http.Request.Body = new RefusingBody(failure);
                http.Features.Set<IHttpResponseFeature>(new StartedResponseFeature());
            });

        AssertOneInformationLine(log, failure);
    }

    [Fact]
    public async Task An_IOException_from_anywhere_but_the_body_is_a_failure_like_any_other()
    {
        (HttpContext context, LogCapture log) = await RunLoggedAsync(_ => throw new IOException("A file of the ACME Server's own."));

        Assert.Equal(StatusCodes.Status500InternalServerError, context.Response.StatusCode);
        Assert.Equal("application/problem+json", context.Response.ContentType);
        LogCaptureEntry logged = Assert.Single(log.Entries);
        Assert.Equal(LogLevel.Error, logged.Level);
        Assert.Contains("A file of the ACME Server's own.", logged.Exception, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Another_exception_thrown_after_a_body_read_failed_is_a_failure_like_any_other()
    {
        // Only the exception the read threw is the client's doing; a handler that caught it and
        // then failed in its own way has failed.
        (HttpContext context, LogCapture log) = await RunLoggedAsync(
            async http =>
            {
                try
                {
                    await ReadBodyAsync(http);
                }
                catch (IOException)
                {
                }

                throw new InvalidOperationException("a failure of the handler's own");
            },
            http => http.Request.Body = new RefusingBody(new IOException("The connection failed.")));

        Assert.Equal(StatusCodes.Status500InternalServerError, context.Response.StatusCode);
        Assert.Equal(LogLevel.Error, Assert.Single(log.Entries).Level);
    }

    [Fact]
    public async Task A_cancellation_the_client_did_not_ask_for_is_a_failure_like_any_other()
    {
        HttpContext context = await RunAsync(_ => throw new OperationCanceledException("a timeout of our own"));

        Assert.Equal(StatusCodes.Status500InternalServerError, context.Response.StatusCode);
    }

    [Fact]
    public async Task A_failure_after_the_response_has_started_is_rethrown_because_no_problem_document_can_follow()
    {
        DefaultHttpContext context = new();
        context.Response.Body = new MemoryStream();
        context.Features.Set<IHttpResponseFeature>(new StartedResponseFeature());
        LogCapture log = new();
        using ILoggerFactory factory = LoggerFactory.Create(builder => builder.AddProvider(log));
        UnhandledFailureMiddleware middleware = new(_ => throw new InvalidOperationException("too late"), factory.CreateLogger<UnhandledFailureMiddleware>());

        InvalidOperationException rethrown = await Assert.ThrowsAsync<InvalidOperationException>(() => middleware.InvokeAsync(context));

        Assert.Equal("too late", rethrown.Message);

        // Not answered, so the Diagnostic Log is the only place the failure is seen.
        LogCaptureEntry logged = Assert.Single(log.Entries);
        Assert.Equal(LogLevel.Error, logged.Level);
        Assert.Equal("A request failed after its response had started, so no problem document can be sent.", logged.Message);
        Assert.Contains("too late", logged.Exception, StringComparison.Ordinal);
    }

    /// <summary>
    /// The in-memory test host enforces no body limit, so the exception the in-process server throws
    /// when a body with no declared length grows past it (a <see cref="BadHttpRequestException"/>
    /// with status 413) is thrown from the request body itself, as the server does.
    /// </summary>
    private static async Task<(HttpContext Context, LogCapture Log)> RunOversizedAsync(int statusCode, bool chunked)
    {
        LogCapture log = new();
        using ILoggerFactory factory = LoggerFactory.Create(builder => builder.AddProvider(log));
        DefaultHttpContext context = new()
        {
            TraceIdentifier = "0HNTEST:00000002",
            RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider(),
        };
        context.Response.Body = new MemoryStream();
        context.Request.Body = new RefusingBody(new BadHttpRequestException("Request body too large.", statusCode));

        if (!chunked)
        {
            context.Request.ContentLength = 131072 + 1024;
        }
        else
        {
            context.Request.Headers.TransferEncoding = "chunked";
        }

        UnhandledFailureMiddleware middleware = new(
            async http =>
            {
                // What a handler had set before it read the body goes with the answer it never gave.
                http.Response.Headers["Replay-Nonce"] = "set-before-the-body-was-read";
                using StreamReader reader = new(http.Request.Body);
                await reader.ReadToEndAsync();
            },
            factory.CreateLogger<UnhandledFailureMiddleware>());

        await middleware.InvokeAsync(context);

        return (context, log);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_request_body_over_the_limit_is_a_bare_413_with_no_problem_document_and_no_error(bool chunked)
    {
        (HttpContext context, LogCapture log) = await RunOversizedAsync(StatusCodes.Status413PayloadTooLarge, chunked);

        Assert.Equal(StatusCodes.Status413PayloadTooLarge, context.Response.StatusCode);
        Assert.Null(context.Response.ContentType);
        Assert.Equal(string.Empty, BodyOf(context));
        Assert.False(context.Response.Headers.ContainsKey("Replay-Nonce"));
        Assert.DoesNotContain(log.Entries, entry => entry.Level >= LogLevel.Warning);
        LogCaptureEntry logged = Assert.Single(log.Entries);
        Assert.Equal(LogLevel.Information, logged.Level);
        Assert.Null(logged.Exception);
    }

    [Fact]
    public async Task A_bad_request_the_server_refused_while_reading_the_body_for_another_reason_is_the_clients_doing()
    {
        (HttpContext context, LogCapture log) = await RunOversizedAsync(StatusCodes.Status400BadRequest, chunked: true);

        Assert.Equal(StatusCodes.Status400BadRequest, context.Response.StatusCode);
        Assert.Equal(string.Empty, BodyOf(context));
        Assert.Equal(LogLevel.Information, Assert.Single(log.Entries).Level);
    }

    [Fact]
    public async Task A_bad_request_from_anywhere_but_the_body_is_still_a_failure_like_any_other()
    {
        (HttpContext context, LogCapture log) = await RunLoggedAsync(
            _ => throw new BadHttpRequestException("Not from the body.", StatusCodes.Status400BadRequest));

        Assert.Equal(StatusCodes.Status500InternalServerError, context.Response.StatusCode);
        Assert.Equal(LogLevel.Error, Assert.Single(log.Entries).Level);
    }

    [Fact]
    public async Task A_body_refused_after_the_response_has_started_is_rethrown_because_no_status_can_follow()
    {
        DefaultHttpContext context = new();
        context.Response.Body = new MemoryStream();
        context.Features.Set<IHttpResponseFeature>(new StartedResponseFeature());
        context.Request.Body = new RefusingBody(new BadHttpRequestException("Request body too large.", StatusCodes.Status413PayloadTooLarge));
        UnhandledFailureMiddleware middleware = new(
            async http =>
            {
                using StreamReader reader = new(http.Request.Body);
                await reader.ReadToEndAsync();
            },
            NullLogger<UnhandledFailureMiddleware>.Instance);

        await Assert.ThrowsAsync<BadHttpRequestException>(() => middleware.InvokeAsync(context));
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

    private sealed class StartedResponseFeature : HttpResponseFeature
    {
        public override bool HasStarted => true;
    }
}
