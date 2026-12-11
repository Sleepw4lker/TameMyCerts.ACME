using Microsoft.Extensions.Primitives;
using Microsoft.Net.Http.Headers;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Accounts;
using TameMyCerts.Acme.Server.Protocol;
using TameMyCerts.Acme.Server.Protocol.Jws;

namespace TameMyCerts.Acme.Server.Endpoints;

/// <summary>
/// The account management surface beyond registration: key rollover and the orders list here;
/// deactivation is a POST to the account resource itself.
/// </summary>
public static partial class AcmeEndpoints
{
    /// <summary>The route of keyChange (RFC 8555 §7.3.5).</summary>
    public const string KeyChangePattern = "/" + AcmeUrls.KeyChangePath;

    /// <summary>The route of an Account's orders list (RFC 8555 §7.1.2.1).</summary>
    public const string AccountOrdersPattern = AccountPattern + AcmeUrls.OrdersSuffix;

    private static void MapAccountManagementEndpoints(IEndpointRouteBuilder endpoints)
    {
        endpoints.MapPost(KeyChangePattern, ChangeKey);
        MapPlainGetRefusal(endpoints, KeyChangePattern, PostOnlyRefusal);

        // GET is refused here as on the account resource the list hangs off (ADR 0037); mapped
        // explicitly for the same reason as there, so the fallback does not answer it with a 404.
        endpoints.MapPost(AccountOrdersPattern, PostAccountOrders);
        MapPlainGetRefusal(endpoints, AccountOrdersPattern, AccountResourceRefusal);
    }

    /// <summary>
    /// RFC 8555 §7.3.5. The outer JWS is the Account's, by <c>kid</c>; the rollover itself is
    /// decided above. Success is the account object, unchanged but for the key it does not
    /// show; a key another Account already is answers 409 with that Account in <c>Location</c>,
    /// and an Account that has spent its keyChange window answers 429 with <c>Retry-After</c>.
    /// </summary>
    private static async Task<IResult> ChangeKey(
        HttpContext context,
        JwsRequestReader reader,
        AccountKeyRollover rollover,
        AcmeUrls urls,
        CancellationToken cancellationToken)
    {
        JwsReadResult read = await reader.ReadAsync(context, JwsKeySource.ExistingAccount, cancellationToken);

        if (!read.IsVerified)
        {
            return AcmeResults.Problem(context, read.Problem);
        }

        AccountKeyRolloverResult result = await rollover.RollAsync(read.Request, urls.KeyChange, cancellationToken);

        if (result.IsRolled)
        {
            return AcmeResults.Json(AcmeAccountDocument.For(result.Account, urls));
        }

        if (result.ConflictingAccountUrl is not null)
        {
            context.Response.Headers.Location = result.ConflictingAccountUrl;
        }

        return AcmeResults.Problem(context, result.Problem);
    }

    /// <summary>RFC 8555 §7.1.2.1: the Account's own Orders, to the Account in <c>kid</c>, which must be the one at this URL.</summary>
    private static async Task<IResult> PostAccountOrders(
        string accountId,
        HttpContext context,
        JwsRequestReader reader,
        OrderStore orders,
        AcmeUrls urls,
        TimeProvider clock,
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

        OrdersPosition? after = null;

        if (context.Request.Query.TryGetValue(OrdersCursor.ParameterName, out StringValues cursor)
            && !OrdersCursor.TryDecode(cursor.ToString(), out after))
        {
            return AcmeResults.Problem(AcmeProblem.Malformed("The cursor is not one this ACME Server issued."));
        }

        DateTime now = clock.GetUtcNow().UtcDateTime;
        OrdersPage page = await orders.PageForAccountAsync(
            account.Id,
            now,
            after,
            AcmeOrdersDocument.PageSize,
            cancellationToken);

        if (page.Next is { } next)
        {
            context.Response.Headers.Append(HeaderNames.Link, $"<{urls.AccountOrdersAfter(account.Id, next)}>;rel=\"next\"");
        }

        return AcmeResults.Json(AcmeOrdersDocument.For(page.Orders, now, urls));
    }

    private const string AccountResourceRefusal =
        "This resource answers only a POST signed by the Account's key, as RFC 8555 section 6.3 requires. " +
        "What an Account has been issued is in the ACME Server's Audit Events.";

    private const string PostOnlyRefusal = "This resource answers only a POST, as RFC 8555 section 6.3 requires.";

    /// <summary>
    /// Maps GET and HEAD on a resource that is only ever POSTed to onto the §6.3 refusal. They are
    /// mapped rather than left unmapped because the fallback route takes any method, so an unmapped
    /// request would get its 404 "no such resource" instead of the 405 the RFC asks for. HEAD is
    /// refused with GET (RFC 9110 §9.3.2: it is a GET without the body), the way newNonce maps both.
    /// </summary>
    private static void MapPlainGetRefusal(IEndpointRouteBuilder endpoints, string pattern, string detail) =>
        endpoints.MapMethods(
            pattern,
            ReadOnlyResourceRoutes.GetAndHeadMethods,
            (HttpContext context) => PlainGetIsNotServed(context, detail));

    /// <summary>
    /// RFC 8555 §6.3: a GET on a resource that is not public is 405 with <c>malformed</c>. The
    /// account resource and the orders list are refused where the order, authorization, challenge
    /// and certificate resources tolerate a GET (ADR 0037): Boulder's divergence covers those four
    /// only, none of the target clients fetches these two by GET, and the account URL is the
    /// <c>kid</c> of every signed request, so every proxy and access log in front of the ACME
    /// Server holds it. The answer is the same whether or not the Account exists: nothing is looked
    /// up, so the URL alone discloses nothing. The resources that take a POST and give nothing back
    /// by GET (newAccount, newOrder, revokeCert, keyChange, finalize) are refused the same way
    /// rather than answered with the 404 of a path that is no resource. <c>Allow</c> is
    /// on the response because a 405 requires it (RFC 9110 §15.5.6).
    /// </summary>
    private static IResult PlainGetIsNotServed(HttpContext context, string detail) =>
        AcmeResults.MethodNotAllowed(context, HttpMethods.Post, detail);

    /// <summary>RFC 8555 §7.3: the Account in <c>kid</c> may only act on its own URL.</summary>
    private static IResult NotTheAccountAtThisUrl() => AcmeResults.Problem(
        AcmeProblem.Unauthorized("The Account in 'kid' is not the Account at this URL."));
}
