using System.Diagnostics.CodeAnalysis;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Server.Protocol;

namespace TameMyCerts.Acme.Server.Orders;

/// <summary>Either the Order that was placed, or the problem document that refused it.</summary>
public sealed record OrderPlacementResult
{
    private OrderPlacementResult(Order? order, AcmeProblem? problem)
    {
        Order = order;
        Problem = problem;
    }

    /// <summary>The Order placed, saved with its Authorizations.</summary>
    public Order? Order { get; }

    /// <summary>Why no Order was placed, in the words the client is told.</summary>
    public AcmeProblem? Problem { get; }

    /// <summary>Whether an Order was placed.</summary>
    [MemberNotNullWhen(true, nameof(Order))]
    [MemberNotNullWhen(false, nameof(Problem))]
    public bool IsPlaced => Order is not null;

    /// <summary>The Order was placed.</summary>
    public static OrderPlacementResult Placed(Order order) => new(order, null);

    /// <summary>
    /// No Order was placed, for this reason; a refusal waiting helps with, such as the Identifier
    /// budget's (ADR 0049), carries the wait as the problem's <see cref="AcmeProblem.RetryAfter"/>.
    /// </summary>
    public static OrderPlacementResult Refused(AcmeProblem problem) => new(null, problem);
}
