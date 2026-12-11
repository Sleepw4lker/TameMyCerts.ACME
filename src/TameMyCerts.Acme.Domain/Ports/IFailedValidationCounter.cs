using TameMyCerts.Acme.Domain.Orders;

namespace TameMyCerts.Acme.Domain.Ports;

/// <summary>
/// Where a failed Validation is counted against the Account and the Identifier it was for, so that
/// newOrder can refuse an Identifier that keeps failing (ADR 0049).
/// </summary>
/// <remarks>
/// A port because the Validation engine, which sees an Authorization fail, sits below the rate
/// limits of the ACME Server, which ask the count at newOrder.
/// </remarks>
public interface IFailedValidationCounter
{
    /// <summary>
    /// Counts one failure: an Authorization that Validation made invalid, or a pending one that
    /// had failed an attempt and was deactivated.
    /// </summary>
    /// <param name="accountId">The Account the Authorization belongs to.</param>
    /// <param name="identifier">The Identifier the Authorization is for, as it is keyed.</param>
    void Count(string accountId, Identifier identifier);
}
