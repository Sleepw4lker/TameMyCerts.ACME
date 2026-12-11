namespace TameMyCerts.Acme.Domain.Orders;

/// <summary>The states RFC 8555 §7.1.6 gives an Order. Each member's lowercase name is its wire value.</summary>
public enum OrderStatus
{
    /// <summary>Waiting on at least one Authorization.</summary>
    Pending,

    /// <summary>Every Authorization is valid; the Order can be finalized.</summary>
    Ready,

    /// <summary>Finalized and submitted to the Certification Authority.</summary>
    Processing,

    /// <summary>A certificate was issued.</summary>
    Valid,

    /// <summary>Expired, an Authorization failed, or issuance failed. Clients recover by placing a new Order.</summary>
    Invalid,
}
