using System.Net.Mime;
using TameMyCerts.Acme.Domain;

namespace TameMyCerts.Acme.Server.Protocol;

/// <summary>
/// Writes ACME response bodies, so that every response goes through one place and the wire format
/// stays the thing that is tested.
/// </summary>
public static class AcmeResults
{
    /// <summary>The media type every problem document is answered with.</summary>
    public const string ProblemContentType = "application/problem+json";

    /// <summary>A JSON body, written the way every ACME body is.</summary>
    public static IResult Json<TValue>(TValue value, int statusCode = StatusCodes.Status200OK) =>
        Results.Text(AcmeJson.Serialize(value), MediaTypeNames.Application.Json, statusCode: statusCode);

    /// <summary>
    /// A problem document, answered with its own status code. The one place a failed ACME
    /// transaction reaches the Diagnostic Log: see <see cref="ProblemResult"/>.
    /// </summary>
    public static IResult Problem(AcmeProblem problem) => new ProblemResult(problem);

    /// <summary>
    /// The same, with the <c>Retry-After</c> the problem carries (<see cref="AcmeProblem.RetryAfter"/>)
    /// set on the response: the one place a refusal's wait reaches the client. A problem that
    /// carries none is answered without the header.
    /// </summary>
    /// <param name="context">The request being answered, whose <c>Retry-After</c> is set.</param>
    /// <param name="problem">The problem document.</param>
    public static IResult Problem(HttpContext context, AcmeProblem problem)
    {
        if (problem.RetryAfter is TimeSpan retryAfter)
        {
            RetryAfterHeader.Set(context.Response, retryAfter);
        }

        return Problem(problem);
    }

    /// <summary>A 404 problem document saying that the resource asked for does not exist, and why.</summary>
    public static IResult NotFound(string detail) => Problem(new AcmeProblem
    {
        Type = AcmeProblemTypes.ResourceNotFound,
        Status = StatusCodes.Status404NotFound,
        Detail = detail,
    });

    /// <summary>
    /// RFC 9110 §15.5.6: 405 with <c>Allow</c> naming <paramref name="allow"/>, as a
    /// <c>malformed</c> problem document, the shape RFC 8555 §6.3 gives the refusal of a plain GET.
    /// </summary>
    public static IResult MethodNotAllowed(HttpContext context, string allow, string detail)
    {
        context.Response.Headers.Allow = allow;

        return Problem(new AcmeProblem
        {
            Type = AcmeProblemTypes.Malformed,
            Status = StatusCodes.Status405MethodNotAllowed,
            Detail = detail,
        });
    }
}
