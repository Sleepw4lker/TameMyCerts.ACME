using System.Diagnostics.CodeAnalysis;
using TameMyCerts.Acme.Server.Protocol;
using TameMyCerts.Acme.Server.RateLimiting;

namespace TameMyCerts.Acme.Server.Orders;

/// <summary>What the newOrder limit said about one Order: that it may be placed, and at what cost.</summary>
/// <param name="IsAllowed">Whether the Order may be placed.</param>
/// <param name="RetryAfter">
/// How long is left in the window that refused the Order; otherwise zero.
/// </param>
/// <param name="IsExempt">
/// Whether a Renewal Exemption covered the Order: the duplicate certificate limit is not asked
/// afterwards. A renewal through a Replacement Claim inside its Renewal Window is spared it
/// (ADR 0076); a renewal of a held Identifier set was found within it before it was exempted.
/// </param>
/// <param name="Problem">
/// The <c>rateLimited</c> problem document that refuses the Order: the newOrder limit's standard
/// one, or the Identifier budget's, which names the budget; null when the Order may be placed.
/// </param>
public sealed record NewOrderAllowanceResult(
    [property: MemberNotNullWhen(false, nameof(NewOrderAllowanceResult.Problem))] bool IsAllowed,
    TimeSpan RetryAfter,
    bool IsExempt = false,
    AcmeProblem? Problem = null)
{
    /// <summary>
    /// The Order is a renewal covered by a Renewal Exemption, so it is placed without taking a
    /// permit at all.
    /// </summary>
    public static NewOrderAllowanceResult Exempt { get; } = new(true, TimeSpan.Zero, IsExempt: true);

    /// <summary>The Order is within the Account's window, and has taken a permit from it.</summary>
    public static NewOrderAllowanceResult Allowed { get; } = new(true, TimeSpan.Zero);

    /// <summary>The Account has spent its window; the Order is not placed.</summary>
    /// <param name="problem">The newOrder limit's refusal, which carries how long is left in the window.</param>
    public static NewOrderAllowanceResult Refused(AcmeProblem problem) =>
        new(false, problem.RetryAfter.GetValueOrDefault(), Problem: problem);

    /// <summary>The address has spent its budget of Identifiers; the Order is not placed.</summary>
    /// <param name="retryAfter">How long is left in the window.</param>
    /// <param name="requested">How many Identifiers the Order named.</param>
    /// <param name="permitLimit">The budget of Identifiers per window.</param>
    /// <param name="window">How long the window lasts.</param>
    public static NewOrderAllowanceResult IdentifierBudgetRefused(
        TimeSpan retryAfter,
        int requested,
        int permitLimit,
        TimeSpan window) =>
        new(false, retryAfter, Problem: RateLimitRejection.IdentifierBudgetProblemFor(retryAfter, requested, permitLimit, window));
}
