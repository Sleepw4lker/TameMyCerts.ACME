using System.Text.Json.Serialization;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Accounts;

namespace TameMyCerts.Acme.Server.Protocol;

/// <summary>The account object of RFC 8555 §7.1.2, as a client sees it.</summary>
/// <remarks>
/// The key is not echoed: the client has it, and nothing in any target client reads it back.
/// There is no <c>contact</c> member: the ACME Server stores no contact addresses, and the member
/// is optional (RFC 8555 §7.1.2).
/// </remarks>
public sealed record AcmeAccountDocument
{
    /// <summary>The Account's status: <c>valid</c> or <c>deactivated</c>.</summary>
    [JsonPropertyName("status")]
    [JsonPropertyOrder(1)]
    public required string Status { get; init; }

    /// <summary>The URL of the Account's orders list.</summary>
    [JsonPropertyName("orders")]
    [JsonPropertyOrder(2)]
    public required string Orders { get; init; }

    /// <summary>The Account as a client is shown it.</summary>
    public static AcmeAccountDocument For(Account account, AcmeUrls urls) => new()
    {
        Status = account.Status.ToWireName(),
        Orders = urls.AccountOrders(account.Id),
    };
}
