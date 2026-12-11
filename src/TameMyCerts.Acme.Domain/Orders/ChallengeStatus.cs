namespace TameMyCerts.Acme.Domain.Orders;

/// <summary>The states RFC 8555 §7.1.6 gives a Challenge. Each member's lowercase name is its wire value.</summary>
public enum ChallengeStatus
{
    /// <summary>Offered; the client has not asked for it to be attempted.</summary>
    Pending,

    /// <summary>Queued for Validation, or between attempts. A Challenge being retried stays here.</summary>
    Processing,

    /// <summary>An attempt succeeded.</summary>
    Valid,

    /// <summary>The Challenge failed for good. Its error is attached.</summary>
    Invalid,
}
