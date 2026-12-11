using System.Diagnostics.CodeAnalysis;
using TameMyCerts.Acme.Server.Protocol;
using TameMyCerts.Acme.Server.Protocol.Jws;

namespace TameMyCerts.Acme.Server.Endpoints;

/// <summary>The one way a POST to a resource an Account owns is read.</summary>
public static partial class AcmeEndpoints
{
    /// <summary>
    /// Reads a POST to a resource an Account owns, in the order every such handler answers in: the
    /// JWS is verified as an existing Account's, then the resource is looked up (404 when there is
    /// none), then it must be that Account's (RFC 8555 §7.1). The payload is the handler's to judge
    /// afterwards, so that a request for a resource that is not the signer's is refused as such
    /// whatever it carries. Called explicitly by each handler rather than run as an endpoint
    /// filter, so that the order stays visible where the handler's own judgements follow it.
    /// </summary>
    /// <param name="context">The request.</param>
    /// <param name="reader">The JWS reader.</param>
    /// <param name="find">Looks the resource up by the identifier in its URL; called only once the JWS is verified.</param>
    /// <param name="ownerOf">The Account identifier the resource belongs to.</param>
    /// <param name="noSuchResource">The 404 for an identifier that names no resource.</param>
    /// <param name="resource">What the resource is called in the refusal of another Account's request.</param>
    /// <param name="cancellationToken">Cancels reading the request and the lookup.</param>
    private static async Task<OwnedRequest<T>> ReadOwnedAsync<T>(
        HttpContext context,
        JwsRequestReader reader,
        Func<CancellationToken, Task<T?>> find,
        Func<T, string> ownerOf,
        Func<IResult> noSuchResource,
        string resource,
        CancellationToken cancellationToken)
        where T : class
    {
        JwsReadResult read = await reader.ReadAsync(context, JwsKeySource.ExistingAccount, cancellationToken);

        if (!read.IsVerified)
        {
            return OwnedRequest<T>.Refused(AcmeResults.Problem(context, read.Problem));
        }

        T? found = await find(cancellationToken);

        if (found is null)
        {
            return OwnedRequest<T>.Refused(noSuchResource());
        }

        if (!string.Equals(ownerOf(found), read.Request.Account!.Id, StringComparison.Ordinal))
        {
            return OwnedRequest<T>.Refused(NotYours(resource));
        }

        return OwnedRequest<T>.Owned(read.Request, found);
    }

    /// <summary>RFC 8555 §7.1: the resource belongs to another Account.</summary>
    private static IResult NotYours(string resource) => AcmeResults.Problem(
        AcmeProblem.Unauthorized($"This {resource} belongs to another Account."));

    /// <summary>
    /// Either the verified request and the resource it is for, which is the signing Account's, or
    /// the answer that refuses the request.
    /// </summary>
    /// <typeparam name="T">The resource.</typeparam>
    private sealed class OwnedRequest<T>
        where T : class
    {
        private OwnedRequest(VerifiedJws? request, T? resource, IResult? refusal)
        {
            Request = request;
            Resource = resource;
            Refusal = refusal;
        }

        /// <summary>The request, its signature verified, when the resource is the signer's.</summary>
        public VerifiedJws? Request { get; }

        /// <summary>The resource, when it is the signer's.</summary>
        public T? Resource { get; }

        /// <summary>The answer to the request, when it is refused before its payload is read.</summary>
        public IResult? Refusal { get; }

        /// <summary>Whether the request may go on to its payload.</summary>
        [MemberNotNullWhen(true, nameof(Request), nameof(Resource))]
        [MemberNotNullWhen(false, nameof(Refusal))]
        public bool IsOwned => Refusal is null;

        public static OwnedRequest<T> Owned(VerifiedJws request, T resource) => new(request, resource, null);

        public static OwnedRequest<T> Refused(IResult refusal) => new(null, null, refusal);
    }
}
