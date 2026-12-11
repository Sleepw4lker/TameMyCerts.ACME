using TameMyCerts.Acme.Server.Protocol;

namespace TameMyCerts.Acme.Server.Endpoints;

/// <summary>
/// Maps a resource that is read with GET: HEAD next to it, and a 405 for every other method on its
/// path. RFC 9110 §9.1 has a general-purpose server support both GET and HEAD, and monitors, load
/// balancer probes and link checkers often send HEAD.
/// </summary>
internal static class ReadOnlyResourceRoutes
{
    /// <summary>The <c>Allow</c> of a resource that answers GET and HEAD only.</summary>
    public const string GetAndHead = "GET, HEAD";

    /// <summary>The <c>Allow</c> of a resource that answers a POST-as-GET as well (RFC 8555 §6.3).</summary>
    public const string GetHeadAndPost = "GET, HEAD, POST";

    /// <summary>The methods a resource read with GET is mapped to: GET and HEAD.</summary>
    public static readonly string[] GetAndHeadMethods = [HttpMethods.Get, HttpMethods.Head];

    /// <summary>
    /// Maps <paramref name="handler"/> to GET and HEAD on <paramref name="pattern"/>, and every other
    /// method to a 405 that names <paramref name="allow"/>.
    /// </summary>
    /// <remarks>
    /// <para>
    /// HEAD runs the GET handler itself, so the status, the headers, the access rules and anything a
    /// handler counts are the same for both; the server sends no body for HEAD (RFC 9110 §9.3.2).
    /// </para>
    /// <para>
    /// The refusal is mapped with no method at all rather than with a list of methods. A list would
    /// leave out every method not on it (WebDAV's, or one a scanner makes up), and those would fall
    /// through to the fallback's 404 again, which takes any method. An endpoint with no method does
    /// not shadow the ones that have one: routing ranks an endpoint whose HTTP method metadata
    /// matches above one with none, so GET, HEAD and a separately mapped POST still reach their own
    /// handlers, and the refusal answers only what nothing else on the path takes. OPTIONS is one of
    /// those: there is no CORS (<c>standards-conformance.md</c>), so it is refused like the rest.
    /// </para>
    /// </remarks>
    public static void MapReadOnly(
        this IEndpointRouteBuilder endpoints,
        string pattern,
        Delegate handler,
        string allow = GetAndHead)
    {
        endpoints.MapMethods(pattern, GetAndHeadMethods, handler);
        endpoints.Map(
            pattern,
            (HttpContext context) => AcmeResults.MethodNotAllowed(
                context,
                allow,
                $"This resource answers only the methods in Allow: {allow}."));
    }
}
