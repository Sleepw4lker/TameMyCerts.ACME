using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Ports;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Accounts;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.Protocol;
using TameMyCerts.Acme.Server.Protocol.Jws;
using TameMyCerts.Acme.Server.RateLimiting;
using TameMyCerts.Acme.Validation;

namespace TameMyCerts.Acme.Server.Endpoints;

/// <summary>
/// The ACME Server's HTTP surface: the directory, nonces and Accounts here, the Order lifecycle in
/// its own part.
/// </summary>
public static partial class AcmeEndpoints
{
    /// <summary>The route of the directory: the one URL a client configures (ADR 0050).</summary>
    public const string DirectoryPattern = "/" + AcmeUrls.DirectoryPath;

    /// <summary>The route of newNonce.</summary>
    public const string NewNoncePattern = "/" + AcmeUrls.NewNoncePath;

    /// <summary>The route of newAccount; an Account is global to the ACME Server.</summary>
    public const string NewAccountPattern = "/" + AcmeUrls.NewAccountPath;

    /// <summary>The route of an Account resource.</summary>
    public const string AccountPattern = "/" + AcmeUrls.AccountPathPrefix + "{accountId}";

    private const string FallbackPattern = "/{*path}";

    /// <summary>
    /// Maps every ACME resource — directory, nonces, Accounts, Orders, renewal information and
    /// revocation — with the rate limits that apply to them.
    /// </summary>
    public static void MapAcmeEndpoints(this IEndpointRouteBuilder endpoints)
    {
        // RFC 8555 §6.3: the directory and newNonce answer a POST-as-GET as well as a GET. The
        // request is an Account's, as on every other resource, and the nonce it carries is the one
        // it consumed, so neither answer touches the nonce limit. The POST is mapped on its own, so
        // the refusal of every other method leaves it alone and names it in Allow.
        endpoints.MapReadOnly(DirectoryPattern, GetDirectory, ReadOnlyResourceRoutes.GetHeadAndPost);
        endpoints.MapPost(DirectoryPattern, PostAsGetDirectory);

        // RFC 8555 §7.2: HEAD is 200, GET is 204, and both carry a nonce. The limit is asked in the
        // handler rather than by the middleware, because a badNonce refusal spends from the same
        // window and only the JWS reader knows of one (ADR 0065).
        endpoints.MapMethods(NewNoncePattern, [HttpMethods.Head], HeadNewNonce);
        endpoints.MapGet(NewNoncePattern, GetNewNonce);
        endpoints.MapPost(NewNoncePattern, PostAsGetNewNonce);

        // The newAccount limit counts Accounts created, so it is asked in the handler, where it is
        // known that the request would create one (ADR 0049).
        endpoints.MapPost(NewAccountPattern, NewAccount);
        MapPlainGetRefusal(endpoints, NewAccountPattern, PostOnlyRefusal);

        // GET is mapped to a refusal rather than left unmapped: the fallback below takes any method,
        // so an unmapped GET would get its 404 "no such resource" instead of the 405 RFC 8555 §6.3
        // asks for. Why GET is refused here at all is with the handler, in the account management
        // part.
        endpoints.MapPost(AccountPattern, PostAccount);
        MapPlainGetRefusal(endpoints, AccountPattern, AccountResourceRefusal);

        MapAccountManagementEndpoints(endpoints);
        MapOrderEndpoints(endpoints);
        MapRevocationEndpoints(endpoints);
        MapRenewalInformationEndpoints(endpoints);
        MapProfileEndpoints(endpoints);
        MapPublicPageEndpoints(endpoints);

        // Anything else is a clean problem document rather than whatever the framework would do
        // with it. A resource read with GET refuses its other methods itself (MapReadOnly), since a
        // method left unmapped on a path that exists would get this 404 instead of a 405. simple-acme probes the directory path with 'directory' appended before it trusts
        // a URL, so an unmatched path is a normal part of a successful client run, not an anomaly.
        //
        // The pattern is spelled out because the parameterless overload constrains the catch-all to
        // ':nonfile', which skips any path whose last segment contains a dot, and such a request
        // would get a bare, empty 404 instead of the problem document.
        endpoints.MapFallback(FallbackPattern, NoSuchResource);
    }

    /// <summary>
    /// RFC 8555 §7.1.1. Refused while the directory offers no Profile (ADR 0055): this is the one
    /// URL every client fetches first and every administrator tries first, so a deployment that
    /// can issue nothing says so here rather than after a Challenge has been validated for nothing.
    /// </summary>
    private static IResult GetDirectory(
        HttpContext context,
        ProfileCatalog profiles,
        IDiscoverySchedule discovery,
        AcmeUrls urls,
        DnsPersistIssuers dnsPersist)
    {
        // One view, so that a directory that offers something lists what that view offers.
        DiscoveryView view = profiles.Current;

        return view.OffersNoProfile
            ? NoProfileOffered(context, discovery)
            : AcmeResults.Json(urls.Directory(view.Offered, dnsPersist.IsOffered ? dnsPersist.Names : null));
    }

    /// <summary>
    /// RFC 8555 §6.3: the directory to a POST-as-GET, the same answer as to a GET, the refusal
    /// while no Profile is offered included.
    /// </summary>
    private static async Task<IResult> PostAsGetDirectory(
        HttpContext context,
        JwsRequestReader reader,
        ProfileCatalog profiles,
        IDiscoverySchedule discovery,
        AcmeUrls urls,
        DnsPersistIssuers dnsPersist,
        CancellationToken cancellationToken) =>
        await ReadPostAsGetAsync(context, reader, cancellationToken) is { } refusal
            ? refusal
            : GetDirectory(context, profiles, discovery, urls, dnsPersist);

    /// <summary>
    /// RFC 8555 §6.3 and §7.2: newNonce to a POST-as-GET is 200, as to a HEAD. The fresh nonce is
    /// the one the JWS reader put on the response.
    /// </summary>
    private static async Task<IResult> PostAsGetNewNonce(
        HttpContext context,
        JwsRequestReader reader,
        CancellationToken cancellationToken)
    {
        if (await ReadPostAsGetAsync(context, reader, cancellationToken) is { } refusal)
        {
            return refusal;
        }

        DoNotCache(context);

        return Results.StatusCode(StatusCodes.Status200OK);
    }

    /// <summary>
    /// Reads a POST-as-GET signed by an existing Account, as the resource's own handler would,
    /// and returns the refusal, or null when the request may be answered. A payload is not a
    /// POST-as-GET; refusing it keeps a client that meant something else from being told all is
    /// well.
    /// </summary>
    private static async Task<IResult?> ReadPostAsGetAsync(
        HttpContext context,
        JwsRequestReader reader,
        CancellationToken cancellationToken)
    {
        JwsReadResult read = await reader.ReadAsync(context, JwsKeySource.ExistingAccount, cancellationToken);

        if (!read.IsVerified)
        {
            return AcmeResults.Problem(context, read.Problem);
        }

        if (read.Request.Payload.Length is not 0)
        {
            return AcmeResults.Problem(AcmeProblem.Malformed(
                "This resource answers a POST-as-GET, whose payload is empty, as RFC 8555 section 6.3 describes."));
        }

        return null;
    }

    /// <summary>
    /// The refusal every resource that needs a Profile answers while the directory offers none:
    /// 503 with <c>Retry-After</c> set to the discovery refresh interval, because the next read of
    /// Active Directory is the earliest the answer can change (ADR 0055). Only the Servable set
    /// decides: a last known good view served through an outage still offers what it holds.
    /// </summary>
    private static IResult NoProfileOffered(HttpContext context, IDiscoverySchedule discovery) =>
        AcmeResults.Problem(context, ProfileProblems.NoneOffered(discovery.RefreshInterval));

    private static Task<IResult> HeadNewNonce(
        HttpContext context,
        NonceRateLimiter nonceLimit,
        NonceStore nonces,
        CancellationToken cancellationToken) =>
        IssueNonceAsync(context, nonceLimit, nonces, Results.StatusCode(StatusCodes.Status200OK), cancellationToken);

    private static Task<IResult> GetNewNonce(
        HttpContext context,
        NonceRateLimiter nonceLimit,
        NonceStore nonces,
        CancellationToken cancellationToken) =>
        IssueNonceAsync(context, nonceLimit, nonces, Results.NoContent(), cancellationToken);

    /// <summary>
    /// A nonce from newNonce, once the address's nonce limit has a permit for it. A refusal carries
    /// none: issuing it is what the limit bounds.
    /// </summary>
    private static async Task<IResult> IssueNonceAsync(
        HttpContext context,
        NonceRateLimiter nonceLimit,
        NonceStore nonces,
        IResult issued,
        CancellationToken cancellationToken)
    {
        if (await nonceLimit.RefusalAsync(AcmeRateLimiter.AddressOf(context), cancellationToken) is { } refusal)
        {
            return AcmeResults.Problem(context, refusal);
        }

        await ReplayNonce.IssueAsync(context, nonces, cancellationToken);
        DoNotCache(context);

        return issued;
    }

    /// <summary>
    /// RFC 8555 §7.3. A key that is already registered gets its Account back with 200 whether or
    /// not the client asked for existing only; one that is not is created, or refused with
    /// <c>accountDoesNotExist</c> when the client asked for existing only, as
    /// <see cref="AccountRegistration"/> decides. The resource is server-wide and global to the
    /// ACME Server.
    /// </summary>
    private static async Task<IResult> NewAccount(
        HttpContext context,
        JwsRequestReader reader,
        AccountRegistration registration,
        AcmeUrls urls,
        CancellationToken cancellationToken)
    {
        JwsReadResult read = await reader.ReadAsync(context, JwsKeySource.EmbeddedKey, cancellationToken);

        if (!read.IsVerified)
        {
            return AcmeResults.Problem(context, read.Problem);
        }

        // RFC 8555 §6.3: a zero-length payload is a POST-as-GET, which newAccount does not serve
        // (a GET on it is refused). Registering it as if it were {} would answer a request the
        // client may not have meant as a registration.
        if (read.Request.Payload.Length is 0)
        {
            return AcmeResults.Problem(AcmeProblem.Malformed(
                "An empty payload is a POST-as-GET, which newAccount does not serve. Send a JSON object, {} at the least."));
        }

        if (!AcmePayload.TryRead(read.Request.Payload, out NewAccountRequest? request, out AcmeProblem? problem))
        {
            return AcmeResults.Problem(problem);
        }

        AccountRegistrationResult result = await registration.RegisterAsync(
            read.Request.Key,
            request,
            RequestOrigin.Of(context),
            AcmeRateLimiter.AddressOf(context),
            cancellationToken);

        if (result.IsRegistered)
        {
            return AccountResponse(
                context,
                urls,
                result.Account,
                result.IsCreated ? StatusCodes.Status201Created : StatusCodes.Status200OK);
        }

        return AcmeResults.Problem(context, result.Problem);
    }

    /// <summary>
    /// RFC 8555 §7.3.2, §7.3.3 and §7.3.6: a POST-as-GET returns the Account; a status of
    /// <c>deactivated</c> deactivates it, which is the only status a client may set. Every other
    /// member of the payload, <c>contact</c> included, is ignored. The Account in <c>kid</c> must be
    /// the one at this URL.
    /// </summary>
    private static async Task<IResult> PostAccount(
        string accountId,
        HttpContext context,
        JwsRequestReader reader,
        AccountDeactivation deactivation,
        AcmeUrls urls,
        CancellationToken cancellationToken)
    {
        JwsReadResult read = await reader.ReadAsync(context, JwsKeySource.ExistingAccount, cancellationToken);

        if (!read.IsVerified)
        {
            return AcmeResults.Problem(context, read.Problem);
        }

        Account account = read.Request.Account!;

        if (!string.Equals(account.Id, accountId, StringComparison.Ordinal))
        {
            return NotTheAccountAtThisUrl();
        }

        if (!AcmePayload.TryRead(read.Request.Payload, out AccountUpdateRequest? request, out AcmeProblem? problem))
        {
            return AcmeResults.Problem(problem);
        }

        if (request.AsksForDeactivation)
        {
            await deactivation.DeactivateAsync(account, cancellationToken);
        }

        LinkTermsOfService(context, urls);

        return AcmeResults.Json(AcmeAccountDocument.For(account, urls));
    }

    private static IResult AccountResponse(HttpContext context, AcmeUrls urls, Account account, int statusCode)
    {
        // The Location is the Account's URL for good: at least one client caches it forever and
        // replays it verbatim as its kid.
        context.Response.Headers.Location = urls.Account(account.Id);
        LinkTermsOfService(context, urls);

        return AcmeResults.Json(AcmeAccountDocument.For(account, urls), statusCode);
    }

    /// <summary>
    /// Boulder puts the Terms of Service on every newAccount and account resource response as a
    /// <c>Link</c> with the <c>terms-of-service</c> relation; so does this ACME Server, and nothing
    /// when there are none.
    /// </summary>
    private static void LinkTermsOfService(HttpContext context, AcmeUrls urls)
    {
        if (urls.TermsOfServiceLink is { } link)
        {
            context.Response.Headers.Link = link;
        }
    }

    private static void DoNotCache(HttpContext context) => context.Response.Headers.CacheControl = "no-store";

    private static IResult NoSuchResource(HttpContext context) =>
        AcmeResults.NotFound($"There is no ACME resource at '{context.Request.Path}'.");
}
