using TameMyCerts.Acme.Domain.Orders;

namespace TameMyCerts.Acme.Persistence.Stores;

/// <summary>One page of an Account's Orders, oldest first.</summary>
/// <param name="Orders">The Orders on the page, with their Authorizations.</param>
/// <param name="Next">Where the following page starts, or null when this is the last.</param>
public sealed record OrdersPage(IReadOnlyList<Order> Orders, OrdersPosition? Next);

/// <summary>
/// A position in an Account's Orders: the creation time and identifier of the last Order of a page,
/// after which the next page begins.
/// </summary>
/// <param name="CreatedAtUtc">When the Order was placed.</param>
/// <param name="Id">The Order's identifier, which breaks a tie between Orders placed at the same moment.</param>
public sealed record OrdersPosition(DateTime CreatedAtUtc, string Id);
