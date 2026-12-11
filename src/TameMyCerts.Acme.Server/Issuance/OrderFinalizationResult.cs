using System.Diagnostics.CodeAnalysis;
using TameMyCerts.Acme.Server.Protocol;

namespace TameMyCerts.Acme.Server.Issuance;

/// <summary>
/// How a finalization ended: with the Order as it now is — valid, or processing under another
/// finalization that got there first — or with the problem document that refuses the request or
/// reports why the Order failed.
/// </summary>
public sealed record OrderFinalizationResult
{
    private OrderFinalizationResult(AcmeProblem? problem)
    {
        Problem = problem;
    }

    /// <summary>What the client is told when the finalization was refused or the Order failed.</summary>
    public AcmeProblem? Problem { get; }

    /// <summary>Whether the client is answered with <see cref="Problem"/> rather than the Order.</summary>
    [MemberNotNullWhen(true, nameof(Problem))]
    public bool IsRefused => Problem is not null;

    /// <summary>The Order is answered as it now stands.</summary>
    public static OrderFinalizationResult Completed { get; } = new(problem: null);

    /// <summary>
    /// The client is answered with this problem. An <see cref="AcmeProblem.Unavailable"/> one tells
    /// it to wait: nothing reached a Certification Authority, so the Order is ready again and the
    /// same finalize may be sent after the problem's <see cref="AcmeProblem.RetryAfter"/>.
    /// </summary>
    public static OrderFinalizationResult Refused(AcmeProblem problem) => new(problem);
}
