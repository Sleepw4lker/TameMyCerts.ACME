using System.Diagnostics.CodeAnalysis;
using TameMyCerts.Acme.Server.Protocol;

namespace TameMyCerts.Acme.Server.Orders;

/// <summary>
/// How a client's deactivation of an Authorization ended: with the Authorization deactivated, or
/// with the problem document that refuses it because nothing is left to give up.
/// </summary>
public sealed record AuthorizationDeactivationResult
{
    private AuthorizationDeactivationResult(AcmeProblem? problem) => Problem = problem;

    /// <summary>Why the Authorization could not be deactivated, in the words the client is told.</summary>
    public AcmeProblem? Problem { get; }

    /// <summary>Whether the client is answered with <see cref="Problem"/> rather than the Authorization.</summary>
    [MemberNotNullWhen(true, nameof(Problem))]
    public bool IsRefused => Problem is not null;

    /// <summary>The Authorization is deactivated and saved.</summary>
    public static AuthorizationDeactivationResult Deactivated { get; } = new(problem: null);

    /// <summary>The Authorization is left as it is, and the client is answered with this problem.</summary>
    public static AuthorizationDeactivationResult Refused(AcmeProblem problem) => new(problem);
}
