using System.Diagnostics.CodeAnalysis;
using TameMyCerts.Acme.Server.Protocol;

namespace TameMyCerts.Acme.Server.Orders;

/// <summary>Either the Order <see cref="OrderAdmission"/> admitted, or the problem document that refused it.</summary>
public sealed record OrderAdmissionResult
{
    private OrderAdmissionResult(Admission? admission, AcmeProblem? problem)
    {
        Admission = admission;
        Problem = problem;
    }

    /// <summary>The Order admitted, to be placed through <see cref="OrderAdmission.PlaceAsync"/>.</summary>
    public Admission? Admission { get; }

    /// <summary>Why the Order was refused, in the words the client is told.</summary>
    public AcmeProblem? Problem { get; }

    /// <summary>Whether the Order was admitted.</summary>
    [MemberNotNullWhen(true, nameof(Admission))]
    [MemberNotNullWhen(false, nameof(Problem))]
    public bool IsAdmitted => Admission is not null;

    internal static OrderAdmissionResult Admitted(Admission admission) => new(admission, null);

    internal static OrderAdmissionResult Refused(AcmeProblem problem) => new(null, problem);
}
