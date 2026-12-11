using System.Diagnostics.CodeAnalysis;
using TameMyCerts.Acme.Server.Protocol;

namespace TameMyCerts.Acme.Server.RateLimiting;

/// <summary>
/// What a failure limit said about one piece of work (<see cref="FailureRateLimiter.CountFailureAsync{T}"/>):
/// the work's result, or the <c>rateLimited</c> problem that refuses the request instead.
/// </summary>
/// <typeparam name="T">What the work returns.</typeparam>
public sealed class FailureLimitOutcome<T>
{
    /// <summary>The work was let through: its result, whether or not it failed.</summary>
    /// <param name="result">What the work returned.</param>
    internal FailureLimitOutcome(T result) => Result = result;

    /// <summary>The request is refused, before the work or once it failed.</summary>
    /// <param name="refusal">The <c>rateLimited</c> problem that refuses it.</param>
    internal FailureLimitOutcome(AcmeProblem refusal)
    {
        Result = default!;
        Refusal = refusal;
    }

    /// <summary>
    /// What the work returned; the default of <typeparamref name="T"/> when the request was refused
    /// before the work was done.
    /// </summary>
    public T Result { get; }

    /// <summary>The <c>rateLimited</c> problem that refuses the request, or null when the work's result stands.</summary>
    public AcmeProblem? Refusal { get; }

    /// <summary>Whether the request is refused rather than answered with the work's result.</summary>
    [MemberNotNullWhen(true, nameof(Refusal))]
    public bool IsRefused => Refusal is not null;
}
