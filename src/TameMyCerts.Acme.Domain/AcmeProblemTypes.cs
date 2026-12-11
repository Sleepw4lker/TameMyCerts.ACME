namespace TameMyCerts.Acme.Domain;

/// <summary>
/// The problem types the ACME Server emits.
/// </summary>
/// <remarks>
/// <para>
/// Conditions the ACME protocol has vocabulary for use the IANA-registered types under
/// <see cref="StandardPrefix"/>, because clients act on them: simple-acme falls back to another
/// algorithm on <see cref="BadSignatureAlgorithm"/>, and every client retries on
/// <see cref="BadNonce"/>.
/// </para>
/// <para>
/// Conditions about the ADCS deployment behind the directory have types of the product's own, under
/// <see cref="Prefix"/>: a URL of the published User Guide, because RFC 9457 prefers a type that
/// leads to documentation a person can read, and a URN would need a namespace identifier registered
/// under RFC 8141, which this product has none of (ADR 0039). Clients compare the string and never
/// fetch it, so it need not resolve. It carries no version, so it is the same in every release; a
/// name keeps its camelCase, as RFC 8555's own do, and is never reused: a type whose meaning changes
/// gets a new name.
/// </para>
/// <para>
/// Every type here has its row in the User Guide's "Problem types" section, and each of the
/// product's own its <c>problem-&lt;type&gt;</c> anchor there, which the documentation tests check.
/// </para>
/// </remarks>
public static class AcmeProblemTypes
{
    /// <summary>The namespace of the problem types RFC 8555 §6.7 registers with IANA, which clients recognise and act on.</summary>
    public const string StandardPrefix = "urn:ietf:params:acme:error:";

    /// <summary>A request named a key that no Account is registered under.</summary>
    public const string AccountDoesNotExist = StandardPrefix + "accountDoesNotExist";

    /// <summary>
    /// An Order named a Predecessor Certificate that an Order which has not become invalid already
    /// holds a Replacement Claim on (RFC 9773 §5), which that section requires be answered 409.
    /// </summary>
    public const string AlreadyReplaced = StandardPrefix + "alreadyReplaced";

    /// <summary>Revocation was asked for a certificate that has already been revoked.</summary>
    public const string AlreadyRevoked = StandardPrefix + "alreadyRevoked";

    /// <summary>The CSR sent at finalization cannot be read, or does not ask for what the Order is for.</summary>
    public const string BadCsr = StandardPrefix + "badCSR";

    /// <summary>The request carried a nonce that is unknown, expired or already used. Every client retries with a fresh one.</summary>
    public const string BadNonce = StandardPrefix + "badNonce";

    /// <summary>The JWK in a request is not a key the ACME Server accepts as an Account key.</summary>
    public const string BadPublicKey = StandardPrefix + "badPublicKey";

    /// <summary>The revocation reason is one this ACME Server does not accept (<see cref="Issuance.RevocationReasons"/>).</summary>
    public const string BadRevocationReason = StandardPrefix + "badRevocationReason";

    /// <summary>The JWS is signed with an algorithm the ACME Server does not accept; simple-acme falls back to another on this.</summary>
    public const string BadSignatureAlgorithm = StandardPrefix + "badSignatureAlgorithm";

    /// <summary>Validation could not connect to the host named by the Identifier for an <c>http-01</c> or <c>tls-alpn-01</c> attempt.</summary>
    public const string Connection = StandardPrefix + "connection";

    /// <summary>Validation could not look up the DNS record a <c>dns-01</c> Challenge depends on.</summary>
    public const string Dns = StandardPrefix + "dns";

    /// <summary>The host answered an <c>http-01</c> Challenge, but not with the expected key authorization.</summary>
    public const string IncorrectResponse = StandardPrefix + "incorrectResponse";

    /// <summary>A request the ACME Server cannot make sense of: unreadable, missing a member, or holding a value of the wrong shape.</summary>
    public const string Malformed = StandardPrefix + "malformed";

    /// <summary>Finalization was asked of an Order that is not ready for it.</summary>
    public const string OrderNotReady = StandardPrefix + "orderNotReady";

    /// <summary>
    /// A <c>dns-persist-01</c> record would have proved control but for its <c>persistUntil</c>,
    /// which has passed (draft-ietf-acme-dns-persist-03 §12.3.1). Reported only for a record that
    /// names this ACME Server, binds the requesting Account and meets any <c>policy=wildcard</c>
    /// requirement, so that it never discloses the state of anyone else's record.
    /// </summary>
    public const string PersistExpired = StandardPrefix + "persistExpired";

    /// <summary>The client sent more requests than a rate limit allows.</summary>
    public const string RateLimited = StandardPrefix + "rateLimited";

    /// <summary>An Identifier of a supported type whose value the ACME Server will not certify.</summary>
    public const string RejectedIdentifier = StandardPrefix + "rejectedIdentifier";

    /// <summary>Something failed on the ACME Server's side or behind it; the client did nothing wrong.</summary>
    public const string ServerInternal = StandardPrefix + "serverInternal";

    /// <summary>
    /// A <c>tls-alpn-01</c> attempt reached the host but the TLS handshake did not yield a
    /// Validation Certificate to judge: it failed, negotiated no <c>acme-tls/1</c>, or used a TLS
    /// version below 1.2 (RFC 8737 §4).
    /// </summary>
    public const string Tls = StandardPrefix + "tls";

    /// <summary>The Account is not allowed to do what it asked, for example because control of an Identifier was not demonstrated.</summary>
    public const string Unauthorized = StandardPrefix + "unauthorized";

    /// <summary>An Identifier of a type the ACME Server does not issue for.</summary>
    public const string UnsupportedIdentifier = StandardPrefix + "unsupportedIdentifier";

    /// <summary>
    /// A newOrder named a profile the directory does not offer (draft-ietf-acme-profiles): a name
    /// no Certificate Template carries, or one that is not Servable, in which case the detail says why.
    /// </summary>
    public const string InvalidProfile = StandardPrefix + "invalidProfile";

    /// <summary>
    /// The base of this product's own problem types, conditions about the ADCS deployment behind the
    /// directory: the type's name follows it, with no version and no fragment.
    /// </summary>
    public const string Prefix = "https://docs.tamemycerts.com/acme-server/problems/";

    /// <summary>
    /// More than one Servable Certificate Template accepts the CSR and the Order named no profile,
    /// so nothing says which was meant. The detail names the candidates (ADR 0050).
    /// </summary>
    public const string AmbiguousProfile = Prefix + "ambiguousProfile";

    /// <summary>
    /// The directory offers no Profile, because no Certificate Template is Servable, so nothing
    /// that needs one — the directory, newOrder, finalize — is served until one is (ADR 0055).
    /// Answered with 503, since the condition is the deployment's and an administrator's to clear.
    /// </summary>
    public const string NoProfileOffered = Prefix + "noProfileOffered";

    /// <summary>A URL names nothing the ACME Server can serve, including a certificate that neither it nor the Certification Authority holds any more.</summary>
    public const string ResourceNotFound = Prefix + "resourceNotFound";

    /// <summary>The Certification Authority refused the request. The detail carries its own words.</summary>
    public const string CertificationAuthorityDenied = Prefix + "certificationAuthorityDenied";

    /// <summary>
    /// The database has reached its size limit (ADR 0021): what would grow it is refused, and
    /// what would not — revocation, certificate retrieval, renewal information — is not.
    /// </summary>
    public const string DatabaseFull = Prefix + "databaseFull";

    /// <summary>
    /// Revocation is enabled, and this host cannot revoke: the AD CS administration library cannot
    /// be loaded on it (ADR 0015). Answered with 503 and no <c>Retry-After</c>, since the condition
    /// is the deployment's and an administrator's to clear, at no time that can be predicted.
    /// </summary>
    public const string RevocationUnavailable = Prefix + "revocationUnavailable";

    /// <summary>
    /// The readiness report was asked for by a caller who is neither on this host nor at an
    /// address the deployment permits (ADR 0028, ADR 0070). What it would have said about the
    /// internal PKI is not published to the network the ACME Server serves.
    /// </summary>
    public const string ReadinessRestricted = Prefix + "readinessRestricted";

    /// <summary>
    /// The request did not arrive over TLS. RFC 8555 section 6.1 requires HTTPS and defines no
    /// error type for the wrong transport, so this one is the product's own (ADR 0075).
    /// </summary>
    public const string HttpsRequired = Prefix + "httpsRequired";

    /// <summary>
    /// The request arrived over TLS, but over a version below TLS 1.2, which RFC 8996 rules out for
    /// an ACME server (RFC 8555 section 6.1 follows RFC 7525). RFC 8555 defines no error type for it,
    /// so this one is the product's own, beside <see cref="HttpsRequired"/> (ADR 0075).
    /// </summary>
    public const string TlsVersionUnsupported = Prefix + "tlsVersionUnsupported";
}
