using TameMyCerts.Acme.Domain;

namespace TameMyCerts.Acme.Server.Protocol;

/// <summary>
/// A problem document as an endpoint's result, and the one place a failed ACME transaction is
/// written to the Diagnostic Log: every request answered with a problem document passes through
/// here, so Information shows each failed transaction once, with the correlation identifier
/// the line already carries, the problem, and the Account and Order when the request named them.
/// </summary>
/// <remarks>
/// <para>
/// The line is Information, not Warning: what a client sends is no business of the administrator's
/// default view, and an anonymous caller must not be able to flood the default level and roll the
/// useful lines out of the capped files. Raise <c>Logging:LogLevel</c> to Information to see the
/// client outcomes (ADR 0009). A <c>badNonce</c> line leaves the detail out, because the detail
/// quotes the nonce the client presented and no nonce reaches the Diagnostic Log
/// (<c>docs/operations/diagnostic-log.md</c>).
/// </para>
/// <para>
/// A problem whose cause was logged where it was decided — a rate limit, a Certification Authority's
/// denial, an unhandled failure — says so (<see cref="AcmeProblem.IsAlreadyLogged"/>) and gets no
/// second line.
/// </para>
/// <para>
/// What the platform threw on the way to a problem (<see cref="AcmeProblem.Cause"/>) is written with
/// the line, never into the problem document (ADR 0086).
/// </para>
/// </remarks>
internal sealed partial class ProblemResult(AcmeProblem problem) : IResult
{
    private const string Unknown = "unknown";

    /// <inheritdoc/>
    public Task ExecuteAsync(HttpContext httpContext)
    {
        ArgumentNullException.ThrowIfNull(httpContext);

        if (!problem.IsAlreadyLogged)
        {
            Record(httpContext);
        }

        return Results
            .Text(AcmeJson.Serialize(problem), AcmeResults.ProblemContentType, statusCode: problem.Status)
            .ExecuteAsync(httpContext);
    }

    private void Record(HttpContext context)
    {
        ILogger logger = context.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(AcmeResults));
        string request = $"{context.Request.Method} {ProblemDetail.Echo(context.Request.Path.ToString())}";
        string account = AcmeRequestContext.AccountOf(context) ?? Unknown;
        string order = context.GetRouteValue("orderId") is string orderId ? ProblemDetail.Echo(orderId) : Unknown;

        if (string.Equals(problem.Type, AcmeProblemTypes.BadNonce, StringComparison.Ordinal))
        {
            Log.RefusedForNonce(logger, request, problem.Status, problem.Type, account);
        }
        else
        {
            Log.Refused(logger, request, problem.Status, problem.Type, problem.Detail, account, order, problem.Cause);
        }
    }

    private static partial class Log
    {
        [LoggerMessage(
            Level = LogLevel.Information,
            Message = "{Request} was answered {Status} {ProblemType}: {Detail} (Account {AccountId}, Order {OrderId})")]
        public static partial void Refused(
            ILogger logger,
            string request,
            int status,
            string problemType,
            string detail,
            string accountId,
            string orderId,
            Exception? cause);

        [LoggerMessage(
            Level = LogLevel.Information,
            Message = "{Request} was answered {Status} {ProblemType}; the client retries with a fresh nonce (Account {AccountId})")]
        public static partial void RefusedForNonce(
            ILogger logger,
            string request,
            int status,
            string problemType,
            string accountId);
    }
}
