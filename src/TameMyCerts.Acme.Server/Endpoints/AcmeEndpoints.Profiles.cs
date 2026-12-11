using Microsoft.AspNetCore.Http.Features;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Server.Protocol;

namespace TameMyCerts.Acme.Server.Endpoints;

/// <summary>
/// The page each Profile's URL in <c>meta.profiles</c> points to (draft-ietf-acme-profiles-02).
/// </summary>
public static partial class AcmeEndpoints
{
    /// <summary>The route of a Profile's page.</summary>
    public const string ProfilePattern = "/" + AcmeUrls.ProfilePathPrefix + "{name}";

    private static void MapProfileEndpoints(IEndpointRouteBuilder endpoints) =>
        endpoints.MapReadOnly(ProfilePattern, GetProfile);

    /// <summary>
    /// A public GET like the directory, since it says nothing the directory's reader could not
    /// read there, and, like the directory, not rate limited: it is a read of the in-memory view.
    /// A name the directory does not offer, because no such Certificate Template exists or none of
    /// its Published Templates is Servable, is 404: the page describes what a client can order, and
    /// a template that cannot be ordered is not described.
    /// </summary>
    private static IResult GetProfile(string name, HttpContext context, ProfileCatalog profiles, AcmeUrls urls)
    {
        name = AcmeUrls.ProfileName(
            name,
            context.Features.GetRequiredFeature<IHttpRequestFeature>().RawTarget,
            context.Request.PathBase.ToUriComponent());
        // One view, so that the page describes the template as the view that resolved it holds it.
        DiscoveryView view = profiles.Current;
        ProfileResolution resolution = view.Resolve(name);

        if (!resolution.IsServable)
        {
            return AcmeResults.NotFound($"The directory offers no profile named '{ProblemDetail.Echo(name)}'.");
        }

        SetPageHeaders(context, ProfilePage.ContentSecurityPolicy);

        return Results.Text(
            ProfilePage.For(resolution.Template, view.SelectionTable.ChosenFor(resolution.Template), view.ExtendedKeyUsageNames, urls),
            ProfilePage.ContentType);
    }
}
