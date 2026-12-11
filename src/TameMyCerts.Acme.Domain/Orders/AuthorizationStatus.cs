namespace TameMyCerts.Acme.Domain.Orders;

/// <summary>The states RFC 8555 §7.1.6 gives an Authorization. Each member's lowercase name is its wire value.</summary>
public enum AuthorizationStatus
{
    /// <summary>Control of the Identifier has not been demonstrated yet.</summary>
    Pending,

    /// <summary>Control was demonstrated. The Authorization is reused until it expires.</summary>
    Valid,

    /// <summary>A Challenge failed for good. The Authorization never becomes valid, and its Orders are invalid.</summary>
    Invalid,

    /// <summary>The client gave it up, or its Account was deactivated.</summary>
    Deactivated,

    /// <summary>Its lifetime ran out while pending or valid. Derived from the clock by <see cref="Authorization.StatusAt"/>.</summary>
    Expired,

    /// <summary>
    /// Taken back by the server: a third party that proved control of the Identifier revoked the
    /// certificate this Account ordered for it. Its Orders are invalid.
    /// </summary>
    Revoked,
}
