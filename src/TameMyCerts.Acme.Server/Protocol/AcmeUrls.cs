using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Composition;
using TameMyCerts.Acme.Validation;

namespace TameMyCerts.Acme.Server.Protocol;

/// <summary>
/// Builds the absolute URLs the ACME Server hands to clients.
/// </summary>
/// <remarks>
/// There is one directory and every resource is server-wide (ADR 0050): Accounts are keyed by JWK
/// thumbprint and global to the ACME Server, an Order carries the Certificate Template it is for
/// once one is chosen, and nonces, key changes, revocation and renewal information follow the
/// Account. Nothing a client is handed names a Certification Authority or a Certificate Template.
/// </remarks>
public sealed class AcmeUrls : IServerUrls
{
    /// <summary>What the hashed Account URIs of dns-persist-01 records are placed under, relative to the base URL.</summary>
    public const string AccountHashPathPrefix = "acme/account-hash/";

    /// <summary>The path of the directory, relative to the base URL: the one URL a client configures.</summary>
    public const string DirectoryPath = "acme/directory";

    /// <summary>The path of newNonce, relative to the base URL.</summary>
    public const string NewNoncePath = "acme/new-nonce";

    /// <summary>The path of newAccount, relative to the base URL.</summary>
    public const string NewAccountPath = "acme/new-account";

    /// <summary>The path of newOrder, relative to the base URL.</summary>
    public const string NewOrderPath = "acme/new-order";

    /// <summary>What an Account's path starts with; its identifier follows.</summary>
    public const string AccountPathPrefix = "acme/account/";

    /// <summary>What an Order's path starts with; its identifier follows.</summary>
    public const string OrderPathPrefix = "acme/order/";

    /// <summary>What an Authorization's path starts with; its identifier follows.</summary>
    public const string AuthorizationPathPrefix = "acme/authz/";

    /// <summary>What a Challenge's path starts with; its identifier follows.</summary>
    public const string ChallengePathPrefix = "acme/chall/";

    /// <summary>What a certificate's path starts with; its Issuance Record's identifier follows.</summary>
    public const string CertificatePathPrefix = "acme/cert/";

    /// <summary>What follows an Order's path to make its finalize URL.</summary>
    public const string FinalizeSuffix = "/finalize";

    /// <summary>What follows an Account's path to make its orders list URL.</summary>
    public const string OrdersSuffix = "/orders";

    /// <summary>The path of revokeCert, relative to the base URL.</summary>
    public const string RevokeCertPath = "acme/revoke-cert";

    /// <summary>The path of keyChange, relative to the base URL.</summary>
    public const string KeyChangePath = "acme/key-change";

    /// <summary>The path renewal information is served under, relative to the base URL.</summary>
    public const string RenewalInfoPath = "acme/renewal-info";

    /// <summary>
    /// What a Profile's page path starts with; the Profile's name follows. Outside <c>acme/</c>
    /// because the page is for a person, not an ACME resource (ADR 0050).
    /// </summary>
    public const string ProfilePathPrefix = "profiles/";

    /// <summary>
    /// The id of the landing page's profile selection section, so a link can name it. It is the
    /// fragment of <see cref="ProfileSelection"/>.
    /// </summary>
    public const string ProfileSelectionFragment = "profile-selection";

    /// <summary>The link relation the Terms of Service URL is carried under (RFC 8555 §7.3).</summary>
    public const string TermsOfServiceRelation = "terms-of-service";

    /// <summary>The link relation that names the directory on every other resource (RFC 8555 §7.1).</summary>
    public const string IndexRelation = "index";

    private readonly Uri _baseUrl;

    /// <summary>Builds every URL on the configured base URL, keeping any path prefix it has.</summary>
    public AcmeUrls(IOptions<AcmeServerOptions> options)
    {
        // A trailing slash makes the base URL a directory for Uri's relative resolution, so a
        // configured path prefix is preserved rather than replaced.
        _baseUrl = new Uri(options.Value.BaseUrl.TrimEnd('/') + "/", UriKind.Absolute);
        TermsOfService = string.IsNullOrWhiteSpace(options.Value.TermsOfServiceUrl)
            ? null
            : options.Value.TermsOfServiceUrl;
        PrivacyPolicy = string.IsNullOrWhiteSpace(options.Value.PrivacyPolicyUrl)
            ? null
            : options.Value.PrivacyPolicyUrl;
    }

    /// <summary>
    /// The URL of the operator's privacy policy, or null when none is configured. Like the Terms of
    /// Service it is hosted wherever the deployment likes; only the landing page links it.
    /// </summary>
    public string? PrivacyPolicy { get; }

    /// <summary>
    /// The URL of the deployment's Terms of Service, or null when it has none. The one URL handed
    /// to clients that is not built on the base URL: the document lives wherever the deployment
    /// hosts it, and it is a client's user who follows it.
    /// </summary>
    public string? TermsOfService { get; }

    /// <summary>
    /// The <c>Link</c> header value naming the Terms of Service, as Boulder puts it on every
    /// Account response, or null when there are none. Double-quoted, no space before the relation:
    /// the exact format a client parses.
    /// </summary>
    public string? TermsOfServiceLink => TermsOfService is null ? null : $"<{TermsOfService}>;rel=\"{TermsOfServiceRelation}\"";

    /// <summary>
    /// The <c>Link</c> header value pointing every resource but the directory back at the
    /// directory (RFC 8555 §7.1). Double-quoted, no space before the relation.
    /// </summary>
    public string DirectoryIndexLink => $"<{Absolute(DirectoryPath)}>;rel=\"{IndexRelation}\"";

    /// <summary>The configured base URL, with the trailing slash every URL is built on.</summary>
    public string Base => _baseUrl.AbsoluteUri;

    /// <summary>The absolute directory URL: the one URL a client configures.</summary>
    public string DirectoryUrl => Absolute(DirectoryPath);

    /// <summary>The absolute URL of the profile selection section of the landing page.</summary>
    public string ProfileSelection => Base + "#" + ProfileSelectionFragment;

    /// <summary>The prefix under which dns-persist-01 records place the hashed Account URI (draft-ietf-acme-dns-persist-03 §4.1).</summary>
    public string AccountHashPrefix => Absolute(AccountHashPathPrefix);

    /// <summary>The absolute newNonce URL.</summary>
    public string NewNonce => Absolute(NewNoncePath);

    /// <summary>The absolute newAccount URL.</summary>
    public string NewAccount => Absolute(NewAccountPath);

    /// <summary>The absolute newOrder URL.</summary>
    public string NewOrder => Absolute(NewOrderPath);

    /// <summary>The absolute revokeCert URL.</summary>
    public string RevokeCert => Absolute(RevokeCertPath);

    /// <summary>The absolute keyChange URL.</summary>
    public string KeyChange => Absolute(KeyChangePath);

    /// <summary>The absolute URL renewal information is served under (RFC 9773).</summary>
    public string RenewalInfo => Absolute(RenewalInfoPath);

    /// <summary>
    /// The Account's URL. Permanent: it is the <c>Location</c> a client caches forever and the
    /// <c>kid</c> it signs every later request with.
    /// </summary>
    public string Account(string accountId) => Absolute(AccountPathPrefix + accountId);

    /// <summary>The URL of the Account's orders list (RFC 8555 §7.1.2.1).</summary>
    public string AccountOrders(string accountId) => Absolute(AccountPathPrefix + accountId + OrdersSuffix);

    /// <summary>The URL of the page of the Account's orders list that follows the one ending at <paramref name="after"/> (RFC 8555 §7.1.2.1).</summary>
    public string AccountOrdersAfter(string accountId, OrdersPosition after) =>
        $"{AccountOrders(accountId)}?{OrdersCursor.ParameterName}={OrdersCursor.Encode(after)}";

    /// <summary>The Order's URL: the <c>Location</c> a client polls.</summary>
    public string Order(string orderId) => Absolute(OrderPathPrefix + orderId);

    /// <summary>The URL the Order's CSR is posted to.</summary>
    public string Finalize(string orderId) => Absolute(OrderPathPrefix + orderId + FinalizeSuffix);

    /// <summary>The Authorization's URL.</summary>
    public string Authorization(string authorizationId) => Absolute(AuthorizationPathPrefix + authorizationId);

    /// <summary>The Challenge's URL, which a client posts to when it is ready to be validated.</summary>
    public string Challenge(string challengeId) => Absolute(ChallengePathPrefix + challengeId);

    /// <summary>
    /// The certificate's URL, named by its Issuance Record rather than its Order, because the Order
    /// is gone after a week and the certificate is served long after that (ADR 0022).
    /// </summary>
    public string Certificate(string certificateId) => Absolute(CertificatePathPrefix + certificateId);

    /// <summary>
    /// The URL of the page that describes a Profile to a person (draft-ietf-acme-profiles-02). The
    /// name is escaped as one path segment, so that no character of a Certificate Template's
    /// <c>cn</c> can change what the URL means or end a client's naive parse of the directory.
    /// </summary>
    public string Profile(string name) => Absolute(ProfilePathPrefix + Uri.EscapeDataString(name));

    /// <summary>
    /// The name a request for a Profile's page asks for, read from the request target as the client
    /// sent it: the inverse of <see cref="Profile"/>, whatever the name holds. The routed name
    /// cannot be: the host decodes the path before routing except for an escaped slash, so there
    /// a name holding <c>/</c> and one holding <c>%2F</c> look the same. The routed name is still
    /// what is used when the host gives no request target in the form the page's URL has, so that
    /// a host that leaves it out costs only the names that need the raw form, not every page.
    /// </summary>
    /// <param name="routedName">The name the route matched, decoded by the host.</param>
    /// <param name="requestTarget">The request target as the host gives it, empty when it gives none.</param>
    /// <param name="pathBase">The escaped path the application is hosted under, empty at the root.</param>
    public static string ProfileName(string routedName, string requestTarget, string pathBase)
    {
        if (!requestTarget.StartsWith(pathBase + "/" + ProfilePathPrefix, StringComparison.OrdinalIgnoreCase))
        {
            return routedName;
        }

        int queryStart = requestTarget.IndexOf('?', StringComparison.Ordinal);
        // Stryker disable once Equality: the request target starts with the path base and a slash, checked above, so a '?' is never its first character
        string path = queryStart < 0 ? requestTarget : requestTarget[..queryStart];

        // The route matched exactly one segment after the prefix, with or without a trailing slash, and
        // the escaped name holds no slash, so the name is the last segment.
        string trimmed = path.TrimEnd('/');

        return Uri.UnescapeDataString(trimmed[(trimmed.LastIndexOf('/') + 1)..]);
    }

    /// <summary>
    /// The directory document, listing the Terms of Service, when there are any, and the Profiles
    /// offered now under <c>meta</c>. Never asked for with no Profile: a directory with none to
    /// offer is not served (ADR 0055).
    /// <paramref name="dnsPersistIssuerDomainNames"/> is null unless dns-persist-01 is offered, and
    /// then <c>meta</c> carries the names and the hash prefix a client needs to publish a record.
    /// </summary>
    public AcmeDirectoryDocument Directory(IReadOnlyList<Profile> profiles, IReadOnlyList<string>? dnsPersistIssuerDomainNames = null) => new()
    {
        NewNonce = NewNonce,
        NewAccount = NewAccount,
        NewOrder = NewOrder,
        RevokeCert = RevokeCert,
        KeyChange = KeyChange,
        RenewalInfo = RenewalInfo,
        Meta = new AcmeDirectoryMetaDocument
        {
            TermsOfService = TermsOfService,
            Profiles = profiles.ToDictionary(profile => profile.Name, profile => Profile(profile.Name), StringComparer.Ordinal),
            IssuerDomainNames = dnsPersistIssuerDomainNames,
            AccountHashPrefix = dnsPersistIssuerDomainNames is null ? null : AccountHashPrefix,
        },
    };

    /// <summary>
    /// The identifier of the Account a <c>kid</c> names, or null when the <c>kid</c> is not one of
    /// this ACME Server's account URLs.
    /// </summary>
    public string? AccountIdOf(string url)
    {
        string prefix = Absolute(AccountPathPrefix);

        if (!url.StartsWith(prefix, StringComparison.Ordinal))
        {
            return null;
        }

        string accountId = url[prefix.Length..];

        return accountId.Length > 0 && !accountId.Contains('/') ? accountId : null;
    }

    /// <summary>
    /// The canonical URL of a request, which is what its JWS <c>url</c> header must name. Built
    /// from the configured base URL rather than the request's host, because <c>X-Forwarded-Host</c>
    /// and <c>Forwarded</c> are never read, from a Trusted Proxy either, and the base URL is what
    /// the client was handed in the first place. The query
    /// string is part of it (RFC 8555 §6.4.1): the next page of the orders list is asked for at a
    /// URL that has one.
    /// </summary>
    public string ForRequest(HttpRequest request) =>
        Absolute(request.Path.ToUriComponent().TrimStart('/') + request.QueryString.ToUriComponent());

    private string Absolute(string relativePath) => new Uri(_baseUrl, relativePath).AbsoluteUri;
}
