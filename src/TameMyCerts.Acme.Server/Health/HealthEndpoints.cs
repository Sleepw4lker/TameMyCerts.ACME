using System.Net;
using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Server.Endpoints;
using TameMyCerts.Acme.Server.Middleware;
using TameMyCerts.Acme.Server.Protocol;
using TameMyCerts.Acme.Validation;

namespace TameMyCerts.Acme.Server.Health;

/// <summary>
/// The two endpoints monitoring reads: the Liveness Endpoint, which is public and says only that
/// the process is up, and the Readiness Endpoint, which says everything else and is not public.
/// </summary>
/// <remarks>
/// Which Certification Authorities exist, which of them are unreachable and how full the database
/// is are all facts about the internal PKI, and a caller on the network the ACME Server is
/// published to has no business with any of them (ADR 0028). Readiness is therefore served by the
/// address the connection comes from: to callers on this host always, and to callers from the
/// ranges in <c>Acme:Health:PermittedReadinessCallers</c> (ADR 0070). Who the caller has
/// authenticated as plays no part, and neither does a Trusted Proxy's Client Address: a request
/// carrying a forwarding header (<see cref="ForwardingHeaders"/>) is never served the report,
/// whoever sent it, because a proxy in front would otherwise hand it to everyone who can reach the proxy.
/// </remarks>
public static class HealthEndpoints
{
    /// <summary>The path both endpoints live under.</summary>
    public const string BasePath = "/health";

    /// <summary>The route of the Liveness Endpoint.</summary>
    public const string LivenessPattern = BasePath + "/live";

    /// <summary>The route of the Readiness Endpoint.</summary>
    public const string ReadinessPattern = BasePath + "/ready";

    /// <summary>
    /// The headers a proxy in front writes about the request it forwards, any of which keeps a
    /// request from the Readiness Report, whatever its value.
    /// </summary>
    public static readonly IReadOnlyList<string> ForwardingHeaders = Array.AsReadOnly(
        [TrustedProxyMiddleware.ForwardedForHeader, "Forwarded", "X-Real-IP", "X-Forwarded-Host", "X-Forwarded-Proto", "Via"]);

    private const string PermittedCallersSetting =
        $"{HealthOptions.SectionName}:{nameof(HealthOptions.PermittedReadinessCallers)}";

    /// <summary>Maps the Liveness and the Readiness Endpoint.</summary>
    public static void MapHealthEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapReadOnly(LivenessPattern, GetLiveness);
        endpoints.MapReadOnly(ReadinessPattern, GetReadiness);
    }

    private static IResult GetLiveness(HttpContext context)
    {
        DoNotCache(context);

        return AcmeResults.Json(LivenessDocument.Up);
    }

    private static IResult GetReadiness(
        HttpContext context,
        ReadinessReport report,
        OwnHostAddresses ownHost,
        IOptionsMonitor<HealthOptions> options)
    {
        DoNotCache(context);

        if (Restricted(context, ownHost, options) is IResult refusal)
        {
            return refusal;
        }

        ReadinessDocument document = report.Compose();

        return AcmeResults.Json(
            document,
            document.IsReady ? StatusCodes.Status200OK : StatusCodes.Status503ServiceUnavailable);
    }

    /// <summary>The refusal for a caller the readiness access rule does not serve, or null for one it does.</summary>
    /// <remarks>
    /// The headers are tested for presence, never for content: a proxy on a permitted address
    /// forwards everyone's request, whichever of them it writes, and a header anyone wrote proves
    /// nothing either way.
    /// </remarks>
    private static IResult? Restricted(HttpContext context, OwnHostAddresses ownHost, IOptionsMonitor<HealthOptions> options)
    {
        if (ForwardingHeaders.Any(context.Request.Headers.ContainsKey))
        {
            return Refusal(
                "The Readiness Report is never served to a request carrying a forwarding header " +
                "(X-Forwarded-For, Forwarded, X-Real-IP, X-Forwarded-Host, X-Forwarded-Proto or Via): " +
                "read it from this host or from an address in " + PermittedCallersSetting + ", not through a proxy.");
        }

        return IsPermitted(context.Connection.RemoteIpAddress, ownHost, options.CurrentValue.PermittedReadinessCallers)
            ? null
            : Refusal($"The Readiness Report is served to callers on this host and to addresses in {PermittedCallersSetting} only.");
    }

    private static IResult Refusal(string detail) => AcmeResults.Problem(new AcmeProblem
    {
        Type = AcmeProblemTypes.ReadinessRestricted,
        Status = StatusCodes.Status403Forbidden,
        Detail = detail,
    });

    /// <summary>
    /// A caller on this host (loopback, or any address of one of the host interfaces, link-local ones
    /// included), or one from a permitted range. The address is the connection's own, never the
    /// Client Address, compared after unwrapping an IPv4-mapped IPv6 one, which is the form IIS
    /// hands over on a dual-stack host.
    /// </summary>
    /// <remarks>
    /// The ranges are read per request rather than held: a monitor polls far less often than the
    /// list is cheap to read, and a reload then takes effect on the next request. They have passed
    /// the validator, at startup or on the reload that installed them (ADR 0059).
    /// </remarks>
    private static bool IsPermitted(IPAddress? remoteAddress, OwnHostAddresses ownHost, string[]? permittedCallers)
    {
        if (remoteAddress is not IPAddress address)
        {
            return false;
        }

        IPAddress caller = ClientAddress.Canonical(address);

        return ownHost.Includes(caller)
            || NetworkRangeList.Parse(permittedCallers ?? [], PermittedCallersSetting).Any(range => range.Contains(caller));
    }

    private static void DoNotCache(HttpContext context) => context.Response.Headers.CacheControl = "no-store";
}
