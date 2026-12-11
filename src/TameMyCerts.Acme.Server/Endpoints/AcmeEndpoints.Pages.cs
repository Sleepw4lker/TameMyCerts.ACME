using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Server.Issuance;
using TameMyCerts.Acme.Server.Protocol;
using TameMyCerts.Acme.Server.Retention;
using TameMyCerts.Acme.Validation;

namespace TameMyCerts.Acme.Server.Endpoints;

/// <summary>
/// The page for a person that is not about one Profile: the landing page at the root of the base
/// URL, which also shows where requests that name no profile land.
/// </summary>
public static partial class AcmeEndpoints
{
    /// <summary>The route of the landing page: the root of the application.</summary>
    public const string LandingPattern = "/";

    private static void MapPublicPageEndpoints(IEndpointRouteBuilder endpoints)
    {
        endpoints.MapReadOnly(LandingPattern, GetLanding);
    }

    /// <summary>
    /// Public like the directory and the Profile pages, since it says nothing they do not, and not
    /// rate limited for the same reason: it is a read of the in-memory view. ACME clients never
    /// request the root, so mapping it takes nothing from them; every other path still reaches the
    /// fallback.
    /// </summary>
    private static IResult GetLanding(
        HttpContext context,
        ProfileCatalog profiles,
        AcmeUrls urls,
        OfferedChallengeTypes offered,
        DnsPersistIssuers issuers,
        IOptionsMonitor<RetentionOptions> retention,
        IOptionsMonitor<IssuanceOptions> issuance)
    {
        SetPageHeaders(context, LandingPage.ContentSecurityPolicy);

        // Read live, like the offered challenge types: a reloaded setting shows on the next request.
        DataProtectionFacts dataProtection = new(
            retention.CurrentValue.AccountDormancy,
            issuance.CurrentValue.RecordClientInRequest);

        // One view, so that the table describes the Profiles the page lists.
        DiscoveryView view = profiles.Current;

        return Results.Text(
            LandingPage.For(view.Offered, view.SelectionTable, urls, offered, issuers, dataProtection),
            LandingPage.ContentType);
    }

    private static void SetPageHeaders(HttpContext context, string contentSecurityPolicy)
    {
        DoNotCache(context);
        context.Response.Headers["Cross-Origin-Opener-Policy"] = "same-origin";
        context.Response.Headers.ContentSecurityPolicy = contentSecurityPolicy;
        // Stryker disable once String: the security headers middleware sets the same value as every response starts
        context.Response.Headers.XContentTypeOptions = "nosniff";
        context.Response.Headers.XFrameOptions = "DENY";
    }
}
