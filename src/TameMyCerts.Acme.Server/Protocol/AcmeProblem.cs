using System.Text.Json.Serialization;
using TameMyCerts.Acme.Domain;

namespace TameMyCerts.Acme.Server.Protocol;

/// <summary>
/// A problem document, which is how every failure is returned: a client shows its user the
/// <c>detail</c>, so it has to say what to do about it.
/// </summary>
public sealed record AcmeProblem
{
    /// <summary>
    /// What every failure at or on the way to a Certification Authority tells a client about its
    /// cause, other than a denial: that there is one, and where an administrator finds it. Neither
    /// a request identifier nor an exception message nor a disposition message nor a Certification
    /// Authority's configuration string reaches a client; the name of the Certification Authority
    /// that issued the client's own certificate may (ADR 0086).
    /// </summary>
    public const string CauseForAdministrators =
        "An administrator of this ACME Server can see the cause in its Readiness Report and Diagnostic Log.";

    /// <summary>The problem type URN, such as <c>urn:ietf:params:acme:error:malformed</c>.</summary>
    [JsonPropertyName("type")]
    [JsonPropertyOrder(1)]
    public required string Type { get; init; }

    /// <summary>What went wrong and what to do about it, in words a client shows its user.</summary>
    [JsonPropertyName("detail")]
    [JsonPropertyOrder(2)]
    public required string Detail { get; init; }

    /// <summary>The HTTP status code the problem is answered with.</summary>
    [JsonPropertyName("status")]
    [JsonPropertyOrder(3)]
    public required int Status { get; init; }

    /// <summary>
    /// The JWS algorithms this ACME Server accepts, carried on <c>badSignatureAlgorithm</c> as RFC
    /// 8555 §6.2 asks, so that a client which can choose picks one of them.
    /// </summary>
    [JsonPropertyName("algorithms")]
    [JsonPropertyOrder(4)]
    public IReadOnlyList<string>? Algorithms { get; init; }

    /// <summary>
    /// Whether the cause of this problem was already written to the Diagnostic Log, at Information
    /// or above, where it was decided. The central line every problem document gets
    /// (<see cref="AcmeResults.Problem(AcmeProblem)"/>) is then left out, so that one failure is one line.
    /// </summary>
    [JsonIgnore]
    public bool IsAlreadyLogged { get; init; }

    /// <summary>
    /// What the platform threw on the way to this problem, if anything. The central line writes it
    /// to the Diagnostic Log; the problem document carries no exception text (ADR 0086).
    /// </summary>
    [JsonIgnore]
    public Exception? Cause { get; init; }

    /// <summary>
    /// How long the client is told to wait before asking again, written as the <c>Retry-After</c>
    /// header by <see cref="AcmeResults.Problem(HttpContext, AcmeProblem)"/>: set by
    /// <see cref="Unavailable"/> and by every <c>rateLimited</c> problem, and null for a problem that
    /// waiting does not help with or whose end cannot be predicted (<see cref="DatabaseFull"/>).
    /// </summary>
    [JsonIgnore]
    public TimeSpan? RetryAfter { get; init; }

    /// <summary>The same problem, marked as already written to the Diagnostic Log where it was decided.</summary>
    public AcmeProblem LoggedAtItsSource() => this with { IsAlreadyLogged = true };

    /// <summary>
    /// How long a client is told to wait when the ACME Server is out of reach of something it needs
    /// and that is expected back in about a minute: a database being restarted, a Certification
    /// Authority being restarted or reconnected.
    /// </summary>
    public static readonly TimeSpan UnavailableRetryAfter = TimeSpan.FromMinutes(1);

    /// <summary>RFC 8555 §6.7 <c>malformed</c>: the request does not comply with the protocol, and the detail says how.</summary>
    public static AcmeProblem Malformed(string detail) => new()
    {
        Type = AcmeProblemTypes.Malformed,
        Status = StatusCodes.Status400BadRequest,
        Detail = detail,
    };

    /// <summary>
    /// RFC 8555 §6.7 <c>unauthorized</c>: the Account is not allowed to do what it asked. Always 403,
    /// as Boulder answers it: a 401 would need a <c>WWW-Authenticate</c> header (RFC 9110 §15.5.2),
    /// which an ACME Server never sends. Every <c>unauthorized</c> this ACME Server answers is built
    /// here, so that the status cannot differ between the places that refuse.
    /// </summary>
    public static AcmeProblem Unauthorized(string detail) => new()
    {
        Type = AcmeProblemTypes.Unauthorized,
        Status = StatusCodes.Status403Forbidden,
        Detail = detail,
    };

    /// <summary>
    /// A newAccount that would create an Account without agreeing to the Terms of Service the
    /// directory names: 400 with <c>malformed</c>, which is RFC 8555 §7.3's MUST as Boulder
    /// answers it. The detail names the URL, since a client shows its user the detail and the
    /// user is who has to read the terms.
    /// </summary>
    public static AcmeProblem TermsOfServiceNotAgreed(string termsOfServiceUrl) => Malformed(
        $"This ACME Server has Terms of Service at {termsOfServiceUrl}. Agree to them by setting " +
        "termsOfServiceAgreed to true in the newAccount request; every ACME client has a switch for it.");

    /// <summary>
    /// A certificate this ACME Server holds no Issuance Record for: 404 with <c>malformed</c>,
    /// which is Boulder's shape for the same case and so what clients expect. The detail says
    /// what the caller wanted done with it and cannot have.
    /// </summary>
    public static AcmeProblem CertificateNotIssuedHere(string detail) => new()
    {
        Type = AcmeProblemTypes.Malformed,
        Status = StatusCodes.Status404NotFound,
        Detail = detail,
    };

    /// <summary>
    /// The Predecessor Certificate an Order named is already claimed by an Order that has not
    /// become invalid: 409, which RFC 9773 §5 requires for this case and this case only. The
    /// detail says what to do, since a client whose earlier Order is still in flight has only to
    /// wait for it.
    /// </summary>
    public static AcmeProblem AlreadyReplaced(string detail) => new()
    {
        Type = AcmeProblemTypes.AlreadyReplaced,
        Status = StatusCodes.Status409Conflict,
        Detail = detail,
    };

    /// <summary>
    /// RFC 8555 §6.7 <c>serverInternal</c>, answered 500: something failed on this ACME Server's side
    /// that is not known to pass. Every such answer is built here, so that the status cannot differ
    /// between the places that give it.
    /// </summary>
    public static AcmeProblem Internal(string detail) => new()
    {
        Type = AcmeProblemTypes.ServerInternal,
        Status = StatusCodes.Status500InternalServerError,
        Detail = detail,
    };

    /// <summary>
    /// A Certification Authority refused the request, or none would take it: 403 under the
    /// project-specific <c>certificationAuthorityDenied</c> type. Every such answer is built here,
    /// so that the status cannot differ between the places that give it.
    /// </summary>
    public static AcmeProblem CertificationAuthorityDenied(string detail) => new()
    {
        Type = AcmeProblemTypes.CertificationAuthorityDenied,
        Status = StatusCodes.Status403Forbidden,
        Detail = detail,
    };

    /// <summary>
    /// RFC 8555 §6.7 <c>serverInternal</c>, answered 503: the ACME Server cannot do what was asked
    /// until something it depends on is back, and nothing was changed, so the client may ask again.
    /// 503 is the HTTP meaning of "temporarily unavailable" (Boulder answers 500 for its own database
    /// errors). The answer carries <c>Retry-After</c> set to <see cref="UnavailableRetryAfter"/>, and
    /// the detail says to retry after it.
    /// </summary>
    public static AcmeProblem Unavailable(string detail) => new()
    {
        Type = AcmeProblemTypes.ServerInternal,
        Status = StatusCodes.Status503ServiceUnavailable,
        Detail = $"{detail} Retry after {RetryAfterHeader.Seconds(UnavailableRetryAfter)} seconds.",
        RetryAfter = UnavailableRetryAfter,
    };

    /// <summary>
    /// Revocation is enabled and cannot be performed on this host, because the AD CS administration
    /// library cannot be loaded (ADR 0015): 503 under a project-specific type, since no registered
    /// type means this. Without a <c>Retry-After</c>, as <see cref="DatabaseFull"/>: the condition
    /// clears only when an administrator acts, and a <c>Retry-After</c> would promise a time. The
    /// detail names no library and no host fact (ADR 0086); the Readiness Report and Admin Event 6393
    /// carry those.
    /// </summary>
    public static AcmeProblem RevocationUnavailable() => new()
    {
        Type = AcmeProblemTypes.RevocationUnavailable,
        Status = StatusCodes.Status503ServiceUnavailable,
        Detail =
            "Revocation is unavailable on this ACME Server at the moment, so the certificate has not been revoked. Ask " +
            $"the PKI administrator to revoke it at the Certification Authority. {CauseForAdministrators}",
    };

    /// <summary>
    /// The database is at its size limit (ADR 0021), so the write that would grow it is refused:
    /// 503, since the condition is the deployment's and an administrator's to clear, under a
    /// project-specific type, since no registered type means this. Deliberately without a
    /// <c>Retry-After</c>, unlike <see cref="Unavailable"/>: the condition clears only when the
    /// retention sweep or an administrator frees space, at no time that can be predicted, and a
    /// <c>Retry-After</c> would promise one. The detail names what was
    /// refused and says what still works, so that an administrator reading a client's log knows
    /// revocation is open to them.
    /// </summary>
    public static AcmeProblem DatabaseFull(string refused) => new()
    {
        Type = AcmeProblemTypes.DatabaseFull,
        Status = StatusCodes.Status503ServiceUnavailable,
        Detail =
            $"The ACME Server's database has reached its size limit, so {refused} is refused until the " +
            "retention sweep or an administrator frees space. Revocation, certificate retrieval and renewal information still work.",
    };
}
