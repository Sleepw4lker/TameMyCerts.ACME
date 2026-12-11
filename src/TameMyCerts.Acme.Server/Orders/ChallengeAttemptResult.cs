using System.Diagnostics.CodeAnalysis;
using TameMyCerts.Acme.Server.Protocol;

namespace TameMyCerts.Acme.Server.Orders;

/// <summary>
/// How a client's request to attempt a Challenge ended: with the Challenge as it now stands,
/// queued for the Validation engine or left as it was, or with the problem document that refuses
/// the request.
/// </summary>
public sealed record ChallengeAttemptResult
{
    private ChallengeAttemptResult(AcmeProblem? problem)
    {
        Problem = problem;
    }

    /// <summary>Why the request is refused, in the words the client is told.</summary>
    public AcmeProblem? Problem { get; }

    /// <summary>Whether the client is answered with <see cref="Problem"/> rather than the Challenge.</summary>
    [MemberNotNullWhen(true, nameof(Problem))]
    public bool IsRefused => Problem is not null;

    /// <summary>The Challenge is answered as it now stands.</summary>
    public static ChallengeAttemptResult Answered { get; } = new(problem: null);

    /// <summary>The Challenge is left as it was, and the client is answered with this problem.</summary>
    public static ChallengeAttemptResult Refused(AcmeProblem problem) => new(problem);
}
