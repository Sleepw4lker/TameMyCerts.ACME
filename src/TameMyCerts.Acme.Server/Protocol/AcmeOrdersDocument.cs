using System.Text.Json.Serialization;
using TameMyCerts.Acme.Domain.Orders;

namespace TameMyCerts.Acme.Server.Protocol;

/// <summary>
/// The orders list of RFC 8555 §7.1.2.1: the URLs of the Account's Orders that are not invalid,
/// oldest first, one page at a time (ADR 0089). An Account may place twenty Orders a minute and
/// the ACME Server keeps them for two weeks (ADR 0021), so the list has no bound a client could
/// be trusted to stay under; the page size is the bound.
/// </summary>
public sealed record AcmeOrdersDocument
{
    /// <summary>The most Orders one page lists.</summary>
    public const int PageSize = 100;

    /// <summary>The URLs of the Account's Orders that are not invalid, oldest first.</summary>
    [JsonPropertyName("orders")]
    public required IReadOnlyList<string> Orders { get; init; }

    /// <summary>The orders list of the given Orders as of <paramref name="now"/>.</summary>
    public static AcmeOrdersDocument For(IEnumerable<Order> orders, DateTime now, AcmeUrls urls) => new()
    {
        Orders =
        [
            .. orders
                .Where(order => order.StatusAt(now) is not OrderStatus.Invalid)
                .Select(order => urls.Order(order.Id)),
        ],
    };
}
