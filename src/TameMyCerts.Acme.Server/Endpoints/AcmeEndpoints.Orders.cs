using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Ports;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.Issuance;
using TameMyCerts.Acme.Server.Orders;
using TameMyCerts.Acme.Server.Protocol;
using TameMyCerts.Acme.Server.Protocol.Jws;
using TameMyCerts.Acme.Server.RateLimiting;
using TameMyCerts.Acme.Validation;

namespace TameMyCerts.Acme.Server.Endpoints;

/// <summary>The Order lifecycle: placing an Order, and reading and driving its Authorizations and Challenges.</summary>
public static partial class AcmeEndpoints
{
    /// <summary>The route of newOrder.</summary>
    public const string NewOrderPattern = "/" + AcmeUrls.NewOrderPath;

    /// <summary>The route of an Order resource.</summary>
    public const string OrderPattern = "/" + AcmeUrls.OrderPathPrefix + "{orderId}";

    /// <summary>The route of an Authorization resource.</summary>
    public const string AuthorizationPattern = "/" + AcmeUrls.AuthorizationPathPrefix + "{authorizationId}";

    /// <summary>The route of a Challenge resource.</summary>
    public const string ChallengePattern = "/" + AcmeUrls.ChallengePathPrefix + "{challengeId}";

    /// <summary>The route an Order is finalized at.</summary>
    public const string FinalizePattern = OrderPattern + AcmeUrls.FinalizeSuffix;

    /// <summary>The route a certificate is downloaded from.</summary>
    public const string CertificatePattern = "/" + AcmeUrls.CertificatePathPrefix + "{certificateId}";

    private const string PemCertificateChainContentType = "application/pem-certificate-chain";

    /// <summary>
    /// How long a client is told to wait before polling an Order that is processing again: a few
    /// seconds, the order of a round trip to the Certification Authority, as Boulder sends.
    /// </summary>
    private static readonly TimeSpan s_processingOrderRetryAfter = TimeSpan.FromSeconds(3);

    private static void MapOrderEndpoints(IEndpointRouteBuilder endpoints)
    {
        endpoints.MapPost(NewOrderPattern, NewOrder);
        MapPlainGetRefusal(endpoints, NewOrderPattern, PostOnlyRefusal);

        // Plain GET is tolerated on the order, authorization and challenge resources, matching
        // Boulder's long-standing divergence from RFC 8555; clients exist that fetch them so.
        endpoints.MapPost(OrderPattern, PostOrder);
        endpoints.MapGet(OrderPattern, GetOrder);
        endpoints.MapPost(AuthorizationPattern, PostAuthorization);
        endpoints.MapGet(AuthorizationPattern, GetAuthorization);
        endpoints.MapPost(ChallengePattern, PostChallenge);
        endpoints.MapGet(ChallengePattern, GetChallenge);
        endpoints.MapPost(FinalizePattern, FinalizeOrder);
        MapPlainGetRefusal(endpoints, FinalizePattern, PostOnlyRefusal);
        endpoints.MapPost(CertificatePattern, PostCertificate);
        endpoints.MapGet(CertificatePattern, GetCertificate);
    }

    /// <summary>
    /// RFC 8555 §7.4, with the <c>profile</c> of draft-ietf-acme-profiles. A Profile the client
    /// names is resolved by <see cref="OrderPlacement"/> before anything else, so that a client
    /// pointed at a Certificate Template that cannot be served is refused before it orders, in the
    /// words for a name nothing carries (ADR 0086); one that names none has its template chosen
    /// at finalization, when the key is known (ADR 0050). While no Profile is
    /// offered at all, no Order is placed, named or not: an Order whose Challenge would be
    /// validated for a certificate nobody can issue is the waste ADR 0055 refuses.
    /// </summary>
    private static async Task<IResult> NewOrder(
        HttpContext context,
        ProfileCatalog profiles,
        IDiscoverySchedule discovery,
        JwsRequestReader reader,
        OrderPlacement placement,
        AcmeUrls urls,
        TimeProvider clock,
        CancellationToken cancellationToken)
    {
        JwsReadResult read = await reader.ReadAsync(context, JwsKeySource.ExistingAccount, cancellationToken);

        if (!read.IsVerified)
        {
            return AcmeResults.Problem(context, read.Problem);
        }

        if (!AcmePayload.TryRead(read.Request.Payload, out NewOrderRequest? request, out AcmeProblem? problem)
            || !request.TryReadIdentifiers(out IReadOnlyList<Identifier>? identifiers, out problem)
            || !request.TryReadReplaces(out ReplacementClaim? claim, out problem)
            || !request.TryReadProfile(out string? profileName, out problem))
        {
            return AcmeResults.Problem(problem);
        }

        // After the request has been judged on its own terms, as the capacity refusal in placement
        // is, so that a malformed one is still told so.
        if (profiles.OffersNoProfile)
        {
            return NoProfileOffered(context, discovery);
        }

        OrderPlacementResult placed = await placement.PlaceAsync(
            read.Request.Account!,
            profileName,
            identifiers,
            claim,
            RequestOrigin.Of(context),
            AcmeRateLimiter.AddressOf(context),
            cancellationToken);

        if (!placed.IsPlaced)
        {
            return AcmeResults.Problem(context, placed.Problem);
        }

        context.Response.Headers.Location = urls.Order(placed.Order.Id);

        return AcmeResults.Json(
            AcmeOrderDocument.For(placed.Order, clock.GetUtcNow().UtcDateTime, urls),
            StatusCodes.Status201Created);
    }

    private static async Task<IResult> PostOrder(
        string orderId,
        HttpContext context,
        JwsRequestReader reader,
        OrderStore orders,
        AcmeUrls urls,
        TimeProvider clock,
        CancellationToken cancellationToken)
    {
        OwnedRequest<Order> owned = await ReadOwnedAsync(
            context,
            reader,
            token => orders.FindByIdAsync(orderId, token),
            order => order.AccountId,
            () => NoSuchOrder(urls, orderId),
            "Order",
            cancellationToken);

        if (!owned.IsOwned)
        {
            return owned.Refusal;
        }

        return OrderResponse(context, urls, owned.Resource, clock.GetUtcNow().UtcDateTime);
    }

    private static async Task<IResult> GetOrder(
        string orderId,
        HttpContext context,
        OrderStore orders,
        AcmeUrls urls,
        TimeProvider clock,
        CancellationToken cancellationToken)
    {
        Order? order = await orders.FindByIdAsync(orderId, cancellationToken);

        return order is null
            ? NoSuchOrder(urls, orderId)
            : OrderResponse(context, urls, order, clock.GetUtcNow().UtcDateTime);
    }

    /// <summary>
    /// RFC 8555 §7.5 and §7.5.2. A POST-as-GET returns the Authorization; a status of
    /// <c>deactivated</c> gives it up, if it is still pending or valid. The Validation engine may
    /// settle the same Authorization at the same moment: a deactivation that loses that race is
    /// applied again over what the engine left, and refused only if nothing is left to give up, so
    /// that a 200 always means the Authorization is gone. While one of its
    /// Challenges is being retried, <c>Retry-After</c> says when the next attempt is due.
    /// </summary>
    private static async Task<IResult> PostAuthorization(
        string authorizationId,
        HttpContext context,
        JwsRequestReader reader,
        AuthorizationStore authorizations,
        AuthorizationDeactivation deactivation,
        AcmeUrls urls,
        TimeProvider clock,
        IOptionsMonitor<ValidationOptions> validationOptions,
        DnsPersistIssuers issuers,
        CancellationToken cancellationToken)
    {
        OwnedRequest<Authorization> owned = await ReadOwnedAsync(
            context,
            reader,
            token => authorizations.FindByIdAsync(authorizationId, token),
            authorization => authorization.AccountId,
            () => NoSuchAuthorization(urls, authorizationId),
            "Authorization",
            cancellationToken);

        if (!owned.IsOwned)
        {
            return owned.Refusal;
        }

        Authorization authorization = owned.Resource;

        if (!AcmePayload.TryRead(owned.Request.Payload, out AuthorizationUpdateRequest? request, out AcmeProblem? problem)
            || !request.TryReadDeactivation(out bool deactivate, out problem))
        {
            return AcmeResults.Problem(problem);
        }

        DateTime now = clock.GetUtcNow().UtcDateTime;

        if (deactivate)
        {
            AuthorizationDeactivationResult deactivated = await deactivation.DeactivateAsync(authorization, now, cancellationToken);

            if (deactivated.IsRefused)
            {
                return AcmeResults.Problem(deactivated.Problem);
            }
        }

        return AuthorizationResponse(context, urls, authorization, now, validationOptions.CurrentValue, issuers);
    }

    private static async Task<IResult> GetAuthorization(
        string authorizationId,
        HttpContext context,
        AuthorizationStore authorizations,
        AcmeUrls urls,
        TimeProvider clock,
        IOptionsMonitor<ValidationOptions> validationOptions,
        DnsPersistIssuers issuers,
        CancellationToken cancellationToken)
    {
        Authorization? authorization = await authorizations.FindByIdAsync(authorizationId, cancellationToken);

        return authorization is null
            ? NoSuchAuthorization(urls, authorizationId)
            : AuthorizationResponse(context, urls, authorization, clock.GetUtcNow().UtcDateTime, validationOptions.CurrentValue, issuers);
    }

    /// <summary>
    /// RFC 8555 §7.5.1. With a payload — <c>{}</c> — the client says it has published its
    /// response: the Challenge is queued for the Validation engine and reported as processing.
    /// Validation is never performed inline (ADR 0005): that would block the request for seconds
    /// and rule out the retries the RFC recommends. The Validation engine is woken instead, so
    /// the first attempt starts as soon as one of its workers is free, at once unless every worker
    /// is busy, and after at most one attempt's transport deadline when one is. A Challenge that is no longer pending is
    /// returned as it is, so that a client which retries the POST after a timeout sees the same
    /// thing it would have seen. An empty payload is a POST-as-GET and starts nothing.
    /// </summary>
    private static async Task<IResult> PostChallenge(
        string challengeId,
        HttpContext context,
        JwsRequestReader reader,
        ChallengeStore challenges,
        ChallengeAttempt attempt,
        AcmeUrls urls,
        TimeProvider clock,
        IOptionsMonitor<ValidationOptions> validationOptions,
        DnsPersistIssuers issuers,
        CancellationToken cancellationToken)
    {
        OwnedRequest<Challenge> owned = await ReadOwnedAsync(
            context,
            reader,
            token => challenges.FindByIdAsync(challengeId, token),
            challenge => challenge.Authorization.AccountId,
            () => NoSuchChallenge(urls, challengeId),
            "Challenge",
            cancellationToken);

        if (!owned.IsOwned)
        {
            return owned.Refusal;
        }

        VerifiedJws signed = owned.Request;
        Challenge challenge = owned.Resource;
        DateTime now = clock.GetUtcNow().UtcDateTime;

        if (signed.Payload.Length > 0)
        {
            if (!AcmePayload.TryRead(signed.Payload, out ChallengeAttemptRequest? request, out AcmeProblem? problem))
            {
                return AcmeResults.Problem(problem);
            }

            ChallengeAttemptResult attempted = await attempt.AttemptAsync(challenge, request, signed.Account!, now, cancellationToken);

            if (attempted.IsRefused)
            {
                return AcmeResults.Problem(context, attempted.Problem);
            }
        }

        return ChallengeResponse(context, urls, challenge, now, validationOptions.CurrentValue, issuers);
    }

    private static async Task<IResult> GetChallenge(
        string challengeId,
        HttpContext context,
        ChallengeStore challenges,
        AcmeUrls urls,
        TimeProvider clock,
        IOptionsMonitor<ValidationOptions> validationOptions,
        DnsPersistIssuers issuers,
        CancellationToken cancellationToken)
    {
        Challenge? challenge = await challenges.FindByIdAsync(challengeId, cancellationToken);

        return challenge is null
            ? NoSuchChallenge(urls, challengeId)
            : ChallengeResponse(context, urls, challenge, clock.GetUtcNow().UtcDateTime, validationOptions.CurrentValue, issuers);
    }

    /// <summary>
    /// RFC 8555 §7.4: the client sends its CSR and the certificate is requested from the
    /// Certification Authority. Answers 200 with the order object, and its URL in <c>Location</c>,
    /// however it went — at least one client treats any other success code as a hard failure —
    /// unless the CSR itself was refused or the Certification Authority failed the request, which
    /// are problem documents. While no
    /// Profile is offered, the finalization is refused before anything is written, so the Order
    /// stays ready for a client to finalize once a Certificate Template is Servable again (ADR 0055).
    /// </summary>
    private static async Task<IResult> FinalizeOrder(
        string orderId,
        HttpContext context,
        ProfileCatalog profiles,
        IDiscoverySchedule discovery,
        JwsRequestReader reader,
        OrderStore orders,
        OrderFinalization finalization,
        IKeyAlgorithmSupport keySupport,
        AcmeUrls urls,
        TimeProvider clock,
        CancellationToken cancellationToken)
    {
        OwnedRequest<Order> owned = await ReadOwnedAsync(
            context,
            reader,
            token => orders.FindByIdAsync(orderId, token),
            order => order.AccountId,
            () => NoSuchOrder(urls, orderId),
            "Order",
            cancellationToken);

        if (!owned.IsOwned)
        {
            return owned.Refusal;
        }

        VerifiedJws signed = owned.Request;
        Order order = owned.Resource;

        if (!AcmePayload.TryRead(signed.Payload, out FinalizeRequest? request, out AcmeProblem? problem)
            || !request.TryReadCertificateSigningRequest(keySupport, out CertificateSigningRequest? csr, out problem))
        {
            return AcmeResults.Problem(problem);
        }

        if (profiles.OffersNoProfile)
        {
            return NoProfileOffered(context, discovery);
        }

        OrderFinalizationResult result = await finalization.FinalizeAsync(
            order,
            signed.Account!,
            signed.Key,
            csr,
            RequestOrigin.Of(context),
            cancellationToken);

        if (result.IsRefused)
        {
            return AcmeResults.Problem(context, result.Problem);
        }

        // RFC 8555 §7.4's finalize example carries the Order's URL, and Apache mod_md before 2.4.27
        // fails a finalize answered without it, losing the certificate just issued. A refusal has none.
        context.Response.Headers.Location = urls.Order(order.Id);

        return OrderResponse(context, urls, order, clock.GetUtcNow().UtcDateTime);
    }

    /// <summary>RFC 8555 §7.4.2: the chain, to the Account that ordered it.</summary>
    private static async Task<IResult> PostCertificate(
        string certificateId,
        HttpContext context,
        JwsRequestReader reader,
        IssuanceRecordStore records,
        ChainCertificateStore chainCertificates,
        CertificateRetrieval retrieval,
        CertificateRetrievalRateLimiter retrievalLimiter,
        AcmeUrls urls,
        CancellationToken cancellationToken)
    {
        OwnedRequest<IssuanceRecord> owned = await ReadOwnedAsync(
            context,
            reader,
            token => records.FindByIdAsync(certificateId, token),
            record => record.AccountId,
            () => NoSuchCertificate(urls, certificateId),
            "certificate",
            cancellationToken);

        if (!owned.IsOwned)
        {
            return owned.Refusal;
        }

        return await CertificateChainResponseAsync(context, owned.Resource, records, chainCertificates, retrieval, retrievalLimiter, cancellationToken);
    }

    /// <summary>A plain GET is tolerated here as on the order, authorization and challenge resources; the chain is public data at an unguessable URL.</summary>
    private static async Task<IResult> GetCertificate(
        string certificateId,
        HttpContext context,
        IssuanceRecordStore records,
        ChainCertificateStore chainCertificates,
        CertificateRetrieval retrieval,
        CertificateRetrievalRateLimiter retrievalLimiter,
        AcmeUrls urls,
        CancellationToken cancellationToken)
    {
        IssuanceRecord? record = await records.FindByIdAsync(certificateId, cancellationToken);

        return record is null
            ? NoSuchCertificate(urls, certificateId)
            : await CertificateChainResponseAsync(context, record, records, chainCertificates, retrieval, retrievalLimiter, cancellationToken);
    }

    /// <summary>
    /// The chain, leaf first, intermediates, no root unless it issued the leaf itself (ADR 0078),
    /// no blank line between certificates: as it was delivered while the cache holds it, and as the
    /// Certification Authority builds it now once the cache is gone (ADR 0022) — which after a CA renewal is a fresher chain under a
    /// byte-identical leaf. Only the second answer costs the CA a round trip, so only it is rate
    /// limited. No alternate chain is linked, since an unresolvable alternate is fatal to at least
    /// one client and there is no second chain to offer.
    /// </summary>
    private static async Task<IResult> CertificateChainResponseAsync(
        HttpContext context,
        IssuanceRecord record,
        IssuanceRecordStore records,
        ChainCertificateStore chainCertificates,
        CertificateRetrieval retrieval,
        CertificateRetrievalRateLimiter retrievalLimiter,
        CancellationToken cancellationToken)
    {
        // The cache is the certificate and the thumbprints of the Chain Certificates above it, in
        // the order they were delivered; one that is missing sends the read to the Certification
        // Authority, as an expired cache does.
        if (await records.FindCachedChainAsync(record.Id, cancellationToken) is CachedChain cachedChain)
        {
            IReadOnlyList<ChainCertificate> held = await chainCertificates
                .FindAsync(cachedChain.ChainCertificateThumbprintList(), cancellationToken);

            if (cachedChain.PemChain(held) is string cached)
            {
                return CertificateChain(cached);
            }
        }

        if (await retrievalLimiter.RefusalAsync(AcmeRateLimiter.AddressOf(context), cancellationToken) is { } refusal)
        {
            return AcmeResults.Problem(context, refusal);
        }

        CertificateRetrievalResult result = await retrieval.RetrieveAsync(record);

        if (result.IsRetrieved)
        {
            return CertificateChain(result.CertificateChainPem);
        }

        return AcmeResults.Problem(context, result.Problem);
    }

    private static IResult CertificateChain(string certificateChainPem) =>
        Results.Text(certificateChainPem, PemCertificateChainContentType);

    /// <summary>
    /// RFC 8555 §7.5.1: the challenge object, with the Authorization linked as <c>up</c>. A
    /// Challenge being retried also says when to look again (§8.2); the other half of its retry
    /// state, an error member, is withheld until it fails, because acme.sh cannot parse one.
    /// </summary>
    private static IResult ChallengeResponse(HttpContext context, AcmeUrls urls, Challenge challenge, DateTime now, ValidationOptions validation, DnsPersistIssuers issuers)
    {
        context.Response.Headers.Link = $"<{urls.Authorization(challenge.AuthorizationId)}>;rel=\"up\"";
        SetRetryAfter(context, challenge.RetryAfterAt(now), validation.MaximumRetryAfter);

        return AcmeResults.Json(AcmeChallengeDocument.For(challenge, urls, issuers));
    }

    /// <summary>
    /// RFC 8555 §7.4: the order object, with a <c>Retry-After</c> of
    /// <see cref="s_processingOrderRetryAfter"/> while the Order is processing. A submission takes a
    /// round trip to the Certification Authority (ADR 0011), so a client that sees the Order
    /// processing, polling alongside its own finalize or answered by a finalize another one
    /// overtook, is told to look again soon rather than left to its own pace.
    /// </summary>
    private static IResult OrderResponse(HttpContext context, AcmeUrls urls, Order order, DateTime now)
    {
        if (order.StatusAt(now) is OrderStatus.Processing)
        {
            RetryAfterHeader.Set(context.Response, s_processingOrderRetryAfter);
        }

        return AcmeResults.Json(AcmeOrderDocument.For(order, now, urls));
    }

    /// <summary>RFC 8555 §7.5: the authorization object, with a <c>Retry-After</c> while one of its Challenges is being retried (§7.5.1).</summary>
    private static IResult AuthorizationResponse(HttpContext context, AcmeUrls urls, Authorization authorization, DateTime now, ValidationOptions validation, DnsPersistIssuers issuers)
    {
        SetRetryAfter(context, authorization.RetryAfterAt(now), validation.MaximumRetryAfter);

        return AcmeResults.Json(AcmeAuthorizationDocument.For(authorization, now, urls, issuers));
    }

    /// <summary>
    /// <c>Retry-After</c> in whole seconds, rounded up so the client never looks before the
    /// attempt is due, at least 1 when it already is, and at most <paramref name="maximum"/>
    /// (ADR 0038).
    /// </summary>
    private static void SetRetryAfter(HttpContext context, TimeSpan? wait, TimeSpan maximum)
    {
        if (wait is TimeSpan due)
        {
            RetryAfterHeader.Set(context.Response, due, maximum);
        }
    }

    // The identifier is what the client supplied, so it is what is bounded; the rest of the URL
    // is the ACME Server's own.
    private static IResult NoSuchOrder(AcmeUrls urls, string orderId) =>
        AcmeResults.NotFound($"There is no Order at '{urls.Order(ProblemDetail.Echo(orderId))}'.");

    private static IResult NoSuchAuthorization(AcmeUrls urls, string authorizationId) =>
        AcmeResults.NotFound($"There is no Authorization at '{urls.Authorization(ProblemDetail.Echo(authorizationId))}'.");

    private static IResult NoSuchChallenge(AcmeUrls urls, string challengeId) =>
        AcmeResults.NotFound($"There is no Challenge at '{urls.Challenge(ProblemDetail.Echo(challengeId))}'.");

    private static IResult NoSuchCertificate(AcmeUrls urls, string certificateId) =>
        AcmeResults.NotFound($"There is no certificate at '{urls.Certificate(ProblemDetail.Echo(certificateId))}'.");
}
