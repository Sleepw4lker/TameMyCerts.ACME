using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Persistence.SqlServer;
using TameMyCerts.Acme.Server.Protocol;

namespace TameMyCerts.Acme.Server.Middleware;

/// <summary>
/// The global exception handler: a failure nothing else dealt with is logged with its exception
/// and answered with a problem document, because RFC 8555 §6.7 expects one and a client prints its
/// <c>detail</c>. A database that cannot be reached, or is busy (a deadlock victim, a lock or
/// command timeout, a connection pool with nothing free; ADR 0119), is 503 <c>serverInternal</c>
/// with <c>Retry-After</c> (<see cref="AcmeProblem.Unavailable"/>), and a busy one is counted towards
/// Admin Event 6206 (<see cref="DatabaseBusyMonitor"/>); anything else is 500
/// <c>serverInternal</c>. Neither carries the exception's text, which can hold connection strings,
/// paths and the like: the detail names the correlation identifier instead, which is what an
/// administrator searches the Diagnostic Log for; a 500 is also reported to the Admin channel as a
/// defect (<see cref="UnhandledExceptionReporter"/>). A request body over the limit, which the server
/// refuses to read, is not a failure: it is answered a bare 413 Content Too Large, with no problem
/// document and an Information line. Nor is a request the client cut short: one whose
/// <see cref="HttpContext.RequestAborted"/> has fired, whatever it then threw, or whose body could
/// not be read because the connection failed or the body was cut off (an <see cref="IOException"/>,
/// which <see cref="BadHttpRequestException"/> is). It gets an Information line with the caller's
/// address, no problem document, and, if the response has not started and the client is still
/// there, a bare 400 Bad Request.
/// </summary>
/// <remarks>
/// <para>
/// Sits under the trace, so that a trace shows the answer the client got, and under the
/// correlation middleware, so that the log line carries the identifier the answer names.
/// </para>
/// <para>
/// A failed body read is recognised here, not where the body is read, so that it is classified once
/// for every endpoint, the ones that read a body later included: the middleware hands the request
/// on with its body wrapped, and the wrapper remembers what a read of it threw. Only that exception,
/// the very object, is the client's doing; an <see cref="IOException"/> from anywhere else (a file,
/// a connection of the ACME Server's own) stays a failure. A failed body read is not counted against
/// the verification failure limit either, which counts only requests that were read: a dropped
/// connection is not a forged request.
/// </para>
/// </remarks>
public sealed partial class UnhandledFailureMiddleware(RequestDelegate next, ILogger<UnhandledFailureMiddleware> logger)
{
    /// <summary>Passes the request on, and answers what it throws.</summary>
    public async Task InvokeAsync(HttpContext context)
    {
        Stream original = context.Request.Body;
        ReadFailureRecordingBody body = new(original);
        context.Request.Body = body;

        try
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await next(context).ConfigureAwait(false);
        }
        catch (Exception exception) when (IsClientsDoing(context, exception, body.Failure))
        {
            // The client went away or cut its body short: nothing to investigate, and nobody to
            // send a problem document to.
            AnswerCutShort(context, exception, logger);
        }
        catch (Exception exception) when (context.Response.HasStarted)
        {
            // Too late for a problem document: the status line is gone. Log it, and let the
            // server end the connection, which is the only way left to say the body is short.
            Log.AbortedAfterResponseStarted(logger, exception);

            throw;
        }
        catch (Exception exception)
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await AnswerAsync(context, exception, logger).ConfigureAwait(false);
        }
        finally
        {
            context.Request.Body = original;
        }
    }

    /// <summary>
    /// Whether the failure is the client's doing: anything thrown once the client has gone away, and
    /// the exception a read of the body threw, unless it is the server's refusal of a body over the
    /// limit, which has an answer of its own.
    /// </summary>
    private static bool IsClientsDoing(HttpContext context, Exception exception, IOException? bodyFailure) =>
        context.RequestAborted.IsCancellationRequested
        || (ReferenceEquals(exception, bodyFailure) && !IsBodyTooLarge(exception));

    private static bool IsBodyTooLarge(Exception exception) =>
        exception is BadHttpRequestException { StatusCode: StatusCodes.Status413PayloadTooLarge };

    /// <summary>
    /// Answers a request the client cut short: a bare 400 if someone is still there to read it and
    /// the status line is not gone, and otherwise nothing. Either way one Information line, without
    /// the exception, so that an anonymous caller cannot fill the default log with it, and no limit
    /// spent.
    /// </summary>
    private static void AnswerCutShort(HttpContext context, Exception exception, ILogger logger)
    {
        string caller = CallerName.Of(context);
        string failure = exception.GetType().Name;

        if (context.RequestAborted.IsCancellationRequested || context.Response.HasStarted)
        {
            Log.CutShort(logger, caller, failure);

            return;
        }

        Log.BodyUnreadable(logger, caller, failure);
        context.Response.Clear();
        context.Response.StatusCode = StatusCodes.Status400BadRequest;
    }

    /// <summary>Whether the exception, or anything it wraps, is a database that could not be reached.</summary>
    internal static bool IsDatabaseUnreachable(Exception exception) => DatabaseFailure.IsUnreachable(exception);

    /// <summary>
    /// Answers a failure nothing handled, on a response that has not started: the bare 413 for a
    /// body over the limit, and otherwise the problem document, logged with the exception. Also
    /// what answers a failure raised above this middleware where the framework would otherwise
    /// render it (<see cref="NoDeveloperExceptionPage"/>).
    /// </summary>
    internal static async Task AnswerAsync(HttpContext context, Exception exception, ILogger logger)
    {
        if (IsBodyTooLarge(exception))
        {
            // The server refused to read past the body limit (the in-process server, for a body
            // with no declared length): an oversized request is the sender's doing, not a failure,
            // and gets the bare 413 that IIS Request Filtering gives one with a declared length.
            Log.RequestBodyTooLarge(logger);
            context.Response.Clear();
            context.Response.StatusCode = StatusCodes.Status413PayloadTooLarge;

            return;
        }

        string correlationId = context.TraceIdentifier;
        AcmeProblem problem;

        if (IsDatabaseUnreachable(exception))
        {
            Log.DatabaseUnreachable(logger, exception);
            problem = AcmeProblem.Unavailable(
                $"The ACME Server's database cannot be reached. Correlation ID {correlationId}: the ACME Server's Diagnostic Log has the details.")
                .LoggedAtItsSource();
        }
        else if (DatabaseFailure.BusyReason(exception) is string busy)
        {
            // Not a defect: counted towards Admin Event 6206, which a database that stays busy
            // raises (ADR 0119). Resolved from the request's services, as the reporter below is.
            Log.DatabaseBusy(logger, exception, busy);
            context.RequestServices.GetService<DatabaseBusyMonitor>()?.Record(exception);
            problem = AcmeProblem.Unavailable(
                $"The ACME Server's database is busy. Correlation ID {correlationId}: the ACME Server's Diagnostic Log has the details.")
                .LoggedAtItsSource();
        }
        else
        {
            Log.Unhandled(logger, exception);

            // A defect, and an Admin Event once a day per exception type (ADR 0009). Resolved from
            // the request's services because this also answers for NoDeveloperExceptionPage.
            context.RequestServices.GetService<UnhandledExceptionReporter>()?.Report(
                exception,
                UnhandledExceptionReporter.RequestOperation,
                correlationId);

            problem = AcmeProblem.Internal(
                $"The ACME Server failed to handle the request, through no fault of the request. Correlation ID {correlationId}: " +
                "the ACME Server's Diagnostic Log has the details.")
                .LoggedAtItsSource();
        }

        context.Response.Clear();

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        await AcmeResults.Problem(context, problem).ExecuteAsync(context).ConfigureAwait(false);
    }

    private static partial class Log
    {
        [LoggerMessage(Level = LogLevel.Information, Message = "A request body over the request body limit was refused and is answered 413 Content Too Large.")]
        public static partial void RequestBodyTooLarge(ILogger logger);

        [LoggerMessage(Level = LogLevel.Information, Message = "A request from {Caller} was cut short by the client ({Failure}) and is not answered.")]
        public static partial void CutShort(ILogger logger, string caller, string failure);

        [LoggerMessage(Level = LogLevel.Information, Message = "The body of a request from {Caller} could not be read ({Failure}), and the request is answered 400 Bad Request.")]
        public static partial void BodyUnreadable(ILogger logger, string caller, string failure);

        [LoggerMessage(Level = LogLevel.Error, Message = "A request failed with an exception nothing handled, and is answered 500 serverInternal.")]
        public static partial void Unhandled(ILogger logger, Exception exception);

        [LoggerMessage(Level = LogLevel.Error, Message = "A request failed because the database could not be reached, and is answered 503 serverInternal.")]
        public static partial void DatabaseUnreachable(ILogger logger, Exception exception);

        [LoggerMessage(Level = LogLevel.Warning, Message = "A request failed because the database is busy ({Reason}), and is answered 503 serverInternal.")]
        public static partial void DatabaseBusy(ILogger logger, Exception exception, string reason);

        [LoggerMessage(Level = LogLevel.Error, Message = "A request failed after its response had started, so no problem document can be sent.")]
        public static partial void AbortedAfterResponseStarted(ILogger logger, Exception exception);
    }

    /// <summary>
    /// The request body, read through: what a read of it throws because the connection failed or
    /// the body was cut off (an <see cref="IOException"/>) is remembered, and thrown on unchanged.
    /// </summary>
    private sealed class ReadFailureRecordingBody(Stream inner) : Stream
    {
        /// <summary>What the last failed read threw, or null if none has failed.</summary>
        public IOException? Failure { get; private set; }

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            try
            {
                return inner.Read(buffer, offset, count);
            }
            catch (IOException exception)
            {
                Failure = exception;

                throw;
            }
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            try
            {
                // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
                return await inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            }
            catch (IOException exception)
            {
                Failure = exception;

                throw;
            }
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
