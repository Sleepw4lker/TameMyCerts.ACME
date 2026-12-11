using Microsoft.Extensions.Options;

namespace TameMyCerts.Acme.Server.RateLimiting;

/// <summary>
/// A limit on <em>failures</em> of work the caller does itself, asked in one operation
/// (<see cref="CountFailureAsync{T}"/>) that looks at the window before the work and takes a permit
/// only once the work has failed.
/// </summary>
/// <remarks>
/// <para>
/// The look before the work refuses a caller already over the limit without the work being done.
/// It decides nothing for a caller it lets through: requests in flight together may all find the
/// window open. The permit taken once the work has failed, before the failure is answered or
/// recorded, is the decision: no more failures are answered as such than the window holds permits,
/// and the rest are refused as <c>rateLimited</c>. A caller that never fails never spends one.
/// </para>
/// <para>
/// Either refusal is told how long is left in the window (RFC 8555 §6.6), so the answer does not
/// depend on which of the two looks refused (ADR 0049).
/// </para>
/// </remarks>
/// <param name="options">The rate limiting configuration, watched for changes.</param>
/// <param name="limit">Which of its limits this one is.</param>
/// <param name="name">The limit's configuration key, for the Diagnostic Log.</param>
/// <param name="subject">What a rejection names as the thing the limit counted against.</param>
/// <param name="clock">What times every window.</param>
/// <param name="logger">Where a rejection is recorded.</param>
public abstract class FailureRateLimiter(
    IOptionsMonitor<RateLimitingOptions> options,
    Func<RateLimitingOptions, RateLimitPolicyOptions> limit,
    string name,
    string subject,
    TimeProvider clock,
    ILogger logger)
    : AcmeRateLimiter(options, limit, name, subject, clock, logger)
{
    /// <summary>
    /// Does the work unless the window is already spent, and takes a permit if it failed: the work's
    /// result, or the <c>rateLimited</c> problem that refuses the request instead.
    /// </summary>
    /// <typeparam name="T">What the work returns.</typeparam>
    /// <param name="partitionKey">What this limit is counted against.</param>
    /// <param name="work">The work whose failures this limit counts.</param>
    /// <param name="isFailure">Whether the work's result is a failure this limit counts.</param>
    /// <param name="cancellationToken">Cancels the work.</param>
    public async Task<FailureLimitOutcome<T>> CountFailureAsync<T>(
        string partitionKey,
        Func<CancellationToken, Task<T>> work,
        Func<T, bool> isFailure,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(work);
        ArgumentNullException.ThrowIfNull(isFailure);

        if (IsSpent(partitionKey, out TimeSpan timeLeft))
        {
            return new FailureLimitOutcome<T>(RateLimitRejection.ProblemFor(timeLeft, Subject));
        }

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        T result = await work(cancellationToken).ConfigureAwait(false);

        if (!isFailure(result) || TryAcquire(partitionKey, 1, out timeLeft))
        {
            return new FailureLimitOutcome<T>(result);
        }

        return new FailureLimitOutcome<T>(RateLimitRejection.ProblemFor(timeLeft, Subject));
    }
}
