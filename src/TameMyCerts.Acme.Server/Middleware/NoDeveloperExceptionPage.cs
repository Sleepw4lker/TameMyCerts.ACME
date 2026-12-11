using Microsoft.AspNetCore.Diagnostics;

namespace TameMyCerts.Acme.Server.Middleware;

/// <summary>
/// Takes the rendering away from the developer exception page, which the framework puts in front of
/// the whole application whenever the hosting environment is <c>Development</c>, and which would
/// answer a failure raised above <see cref="UnhandledFailureMiddleware"/> with the exception's text
/// and stack frames, as HTML, plain text or a problem document. The failure is answered the way the
/// failure handler answers one instead: the problem document naming the correlation identifier, or
/// the bare 413 for a body over the limit.
/// </summary>
/// <remarks>
/// The framework has no setting that leaves the page out, and refusing the environment would refuse
/// it to a developer's own machine too. A filter that answers without calling the next one is the
/// way the page itself offers to be taken over: the page only renders what no filter has answered.
/// Outside <c>Development</c> the page is not there and the filter is never called; a failure above
/// the failure handler then reaches the server, which answers a bare 500.
/// </remarks>
public sealed class NoDeveloperExceptionPage(ILogger<UnhandledFailureMiddleware> logger) : IDeveloperPageExceptionFilter
{
    /// <summary>Answers the failure the way the failure handler does, and never lets the page render it.</summary>
    public Task HandleExceptionAsync(ErrorContext errorContext, Func<ErrorContext, Task> next) =>
        UnhandledFailureMiddleware.AnswerAsync(errorContext.HttpContext, errorContext.Exception, logger);
}
