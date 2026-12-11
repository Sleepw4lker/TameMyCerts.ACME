using System.Diagnostics.CodeAnalysis;

namespace TameMyCerts.Acme.Server.Protocol.Jws;

/// <summary>Either a <see cref="VerifiedJws"/>, or the problem document that refuses the request.</summary>
public sealed record JwsReadResult
{
    private JwsReadResult(VerifiedJws? request, AcmeProblem? problem)
    {
        Request = request;
        Problem = problem;
    }

    /// <summary>The request, its signature verified, when it passed every check.</summary>
    public VerifiedJws? Request { get; }

    /// <summary>Why the request is refused, when it did not.</summary>
    public AcmeProblem? Problem { get; }

    /// <summary>Whether the request passed every check.</summary>
    [MemberNotNullWhen(true, nameof(Request))]
    [MemberNotNullWhen(false, nameof(Problem))]
    public bool IsVerified => Request is not null;

    /// <summary>The request passed every check.</summary>
    public static JwsReadResult Verified(VerifiedJws request) => new(request, null);

    /// <summary>The request is refused with this problem.</summary>
    public static JwsReadResult Refused(AcmeProblem problem) => new(null, problem);
}
