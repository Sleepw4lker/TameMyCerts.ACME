using System.Runtime.ExceptionServices;
using System.Text;
using TameMyCerts.Acme.Server.Protocol;

namespace TameMyCerts.Acme.Server.Middleware;

/// <summary>
/// A Debug-level trace of every request and response — headers and bodies — for diagnosing
/// client-specific behaviour. Off unless the <see cref="Category"/> is set to Debug in the
/// <c>Logging:LogLevel</c> section, which reloads at runtime.
/// </summary>
/// <remarks>
/// The trace does not normalise what it captures: no pretty-printing, no header re-serialisation.
/// Several client accommodations are byte-level formatting, and a normalising trace would hide
/// the very bug it exists to find. The one exception is nonce values, which are redacted with
/// their presence and length left visible (<see cref="ProtocolTraceRedaction"/>). Control and
/// format characters are not lost either: the Diagnostic Log writes each as a visible escape
/// (<see cref="Logging.DiagnosticLogFormatter"/>), which keeps the byte-level detail and keeps a
/// client from rewriting the terminal the trace is read on.
/// </remarks>
public sealed partial class ProtocolTraceMiddleware(RequestDelegate next, ILoggerFactory loggerFactory)
{
    /// <summary>The logging category to raise to Debug: <c>Logging:LogLevel:TameMyCerts.Acme.ProtocolTrace</c>.</summary>
    public const string Category = "TameMyCerts.Acme.ProtocolTrace";

    private static readonly Encoding s_bodyEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: false);

    private readonly ILogger _logger = loggerFactory.CreateLogger(Category);

    /// <summary>
    /// Passes the request on, tracing it and its response when the <see cref="Category"/> is at
    /// Debug; otherwise it adds nothing, not even the response buffering.
    /// </summary>
    public async Task InvokeAsync(HttpContext context)
    {
        if (!_logger.IsEnabled(LogLevel.Debug))
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await next(context).ConfigureAwait(false);

            return;
        }

        // Described into locals: the guard above is what keeps the cost off untraced requests.
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        string requestTrace = await DescribeRequestAsync(context.Request).ConfigureAwait(false);
        Log.Trace(_logger, requestTrace);

        Stream original = context.Response.Body;
        using MemoryStream buffered = new();
        context.Response.Body = buffered;

        try
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await next(context).ConfigureAwait(false);

            string responseTrace = DescribeResponse(context.Response, buffered);
            Log.Trace(_logger, responseTrace);

            buffered.Position = 0;
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await buffered.CopyToAsync(original, context.RequestAborted).ConfigureAwait(false);
        }
        finally
        {
            context.Response.Body = original;
        }
    }

    private static async Task<string> DescribeRequestAsync(HttpRequest request)
    {
        string body;

        try
        {
            request.EnableBuffering();

            using (StreamReader reader = new(request.Body, s_bodyEncoding, detectEncodingFromByteOrderMarks: false, leaveOpen: true))
            {
                // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
                body = ProtocolTraceRedaction.RequestBody(await reader.ReadToEndAsync().ConfigureAwait(false));
            }

            request.Body.Position = 0;
        }
        catch (Exception exception)
        {
            // The trace sits above the failure handler, so what reading the body throws (a body over
            // the limit, a connection that failed) must not escape from here. The request goes on
            // with a body that fails the same way when it is read, so that it gets the answer it
            // gets with the trace off: the bare 413, the bare 400 of a body the client cut short,
            // or the failure handler's problem document.
            request.Body = new FailedRequestBody(ExceptionDispatchInfo.Capture(exception));
            body = $"<not traced; reading it failed with {exception.GetType().Name}>";
        }

        StringBuilder trace = new();
        trace.Append("--> ").Append(request.Method).Append(' ').Append(request.Path).Append(request.QueryString).Append(' ').AppendLine(request.Protocol);
        AppendHeaders(trace, request.Headers);
        trace.AppendLine();
        trace.Append(body);

        return trace.ToString();
    }

    private static string DescribeResponse(HttpResponse response, MemoryStream body)
    {
        StringBuilder trace = new();
        trace.Append("<-- ").Append(response.StatusCode).AppendLine();
        AppendHeaders(trace, response.Headers);
        trace.AppendLine();
        trace.Append(ProtocolTraceRedaction.ResponseBody(s_bodyEncoding.GetString(body.GetBuffer(), 0, (int)body.Length)));

        return trace.ToString();
    }

    private static void AppendHeaders(StringBuilder trace, IHeaderDictionary headers)
    {
        // One line per value, the way the wire had them: joining them would re-serialise the header.
        foreach ((string name, Microsoft.Extensions.Primitives.StringValues values) in headers)
        {
            foreach (string value in ((string[]?)values)!)
            {
                trace.AppendLine(ProtocolTraceRedaction.Header(name, value));
            }
        }
    }

    private static partial class Log
    {
        [LoggerMessage(Level = LogLevel.Debug, Message = "{Trace}")]
        public static partial void Trace(ILogger logger, string trace);
    }

    /// <summary>
    /// A request body the trace could not read, which throws what reading it threw, with the
    /// original stack, wherever the request goes on to read it.
    /// </summary>
    private sealed class FailedRequestBody(ExceptionDispatchInfo failure) : Stream
    {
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
            failure.Throw();

            return 0;
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            Task.FromResult(Read(buffer, offset, count));

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(Read([], 0, 0));

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
