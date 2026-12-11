using System.Globalization;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Server.Protocol;

namespace TameMyCerts.Acme.Server.RateLimiting;

/// <summary>
/// Answers a rejected request with a <c>rateLimited</c> problem document and a <c>Retry-After</c>,
/// which is what an ACME client knows how to wait on.
/// </summary>
/// <remarks>
/// A rejection carries a <c>Replay-Nonce</c> only if the request consumed one: a POST refused
/// inside its handler did, and a client needs a nonce to retry after the wait. One refused before
/// its nonce was consumed — by newNonce, or by the JWS reader — carries none,
/// because a nonce it did not pay for is a row the limit exists to bound (ADR 0065). The client
/// fetches one from newNonce once the wait is over.
/// </remarks>
public static class RateLimitRejection
{
    /// <summary>
    /// The <c>rateLimited</c> problem document of the Identifier budget: it names the budget, so that
    /// a client (or its administrator) can tell this refusal from the per-Account one.
    /// </summary>
    /// <param name="retryAfter">How long is left in the window.</param>
    /// <param name="requested">How many Identifiers the refused Order named.</param>
    /// <param name="permitLimit">The budget of Identifiers per window.</param>
    /// <param name="window">How long the window lasts.</param>
    public static AcmeProblem IdentifierBudgetProblemFor(
        TimeSpan retryAfter,
        int requested,
        int permitLimit,
        TimeSpan window) => RateLimited(
            $"Too many identifiers ordered from this address: the budget is {permitLimit.ToString(CultureInfo.InvariantCulture)} " +
            $"identifiers in {(int)Math.Ceiling(window.TotalHours)} hours, and this order names " +
            $"{requested.ToString(CultureInfo.InvariantCulture)}, more than this address has left; retry after {RetryAfterHeader.Seconds(retryAfter)} seconds. " +
            "This limit applies per ACME Server node.",
            retryAfter);

    /// <summary>
    /// The <c>rateLimited</c> problem document of the failed Validation limit: it names the
    /// Identifier and the limit, so that a client (or its administrator) knows which name to look
    /// at and that waiting alone will not help.
    /// </summary>
    /// <param name="retryAfter">How long is left in the window.</param>
    /// <param name="identifier">The Identifier whose Validation has failed too often.</param>
    /// <param name="permitLimit">How many failed Validations a window allows.</param>
    /// <param name="window">How long the window lasts.</param>
    public static AcmeProblem FailedValidationProblemFor(
        TimeSpan retryAfter,
        Identifier identifier,
        int permitLimit,
        TimeSpan window) => RateLimited(
            $"Validation of {ProblemDetail.Echo(identifier.Canonical)} has failed for this Account as often as the " +
            $"{nameof(RateLimitingOptions.FailedValidation)} limit allows ({permitLimit.ToString(CultureInfo.InvariantCulture)} in " +
            $"{(int)Math.Ceiling(window.TotalMinutes)} minutes); find out why it fails before ordering it again, and retry after " +
            $"{RetryAfterHeader.Seconds(retryAfter)} seconds. This limit applies per ACME Server node.",
            retryAfter);

    /// <summary>
    /// The standard <c>rateLimited</c> problem document, naming what the limit counted against;
    /// every limit builds its refusal with it (<see cref="AcmeRateLimiter.RefusalAsync"/>).
    /// </summary>
    /// <param name="retryAfter">How long is left in the window.</param>
    /// <param name="subject">What the limit counted against: an Account, or the client address.</param>
    public static AcmeProblem ProblemFor(TimeSpan retryAfter, string subject) => RateLimited(
        $"Too many requests from {subject}; retry after {RetryAfterHeader.Seconds(retryAfter)} seconds. " +
        "This limit applies per ACME Server node.",
        retryAfter);

    /// <summary>
    /// The <c>rateLimited</c> problem document of the duplicate certificate limit (ADR 0076): it
    /// names the Identifiers and the window and says nothing of a node, since this limit is counted
    /// from the database and holds across the farm.
    /// </summary>
    /// <param name="retryAfter">How long until the next certificate for the Identifiers may be ordered.</param>
    /// <param name="identifiers">The Identifiers ordered, as a problem document may quote them.</param>
    /// <param name="count">How many certificates the limit allows in a window.</param>
    /// <param name="window">How far back certificates are counted.</param>
    public static AcmeProblem DuplicateCertificateProblemFor(
        TimeSpan retryAfter,
        string identifiers,
        int count,
        TimeSpan window) => RateLimited(
            $"Too many certificates ({count}) have already been issued for exactly this set of identifiers " +
            $"({ProblemDetail.Echo(identifiers)}) in the last {(int)Math.Ceiling(window.TotalHours)} hours; " +
            $"retry after {RetryAfterHeader.Seconds(retryAfter)} seconds. This limit applies to every Account.",
            retryAfter);

    // Every rateLimited answer is built here, with the wait its Retry-After carries. Every limit
    // logs its refusal where it is decided, so the problem needs no line of its own.
    private static AcmeProblem RateLimited(string detail, TimeSpan retryAfter) => new()
    {
        Type = AcmeProblemTypes.RateLimited,
        Status = StatusCodes.Status429TooManyRequests,
        IsAlreadyLogged = true,
        Detail = detail,
        RetryAfter = retryAfter,
    };
}
