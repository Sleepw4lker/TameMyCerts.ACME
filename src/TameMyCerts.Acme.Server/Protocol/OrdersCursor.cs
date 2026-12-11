using System.Buffers.Text;
using System.Globalization;
using System.Text;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Persistence.Stores;

namespace TameMyCerts.Acme.Server.Protocol;

/// <summary>
/// The <c>cursor</c> query parameter of a page of the orders list (RFC 8555 §7.1.2.1, ADR 0089):
/// the position of the last Order of the previous page, which the client treats as opaque. The
/// creation time as ticks, a dot and the identifier, base64url-encoded: under 70 characters, well
/// inside the 256 bytes of query string the web server allows (ADR 0056).
/// </summary>
public static class OrdersCursor
{
    /// <summary>The name of the query parameter.</summary>
    public const string ParameterName = "cursor";

    /// <summary>The cursor that resumes after <paramref name="position"/>.</summary>
    public static string Encode(OrdersPosition position) =>
        Base64Url.EncodeToString(Encoding.UTF8.GetBytes(
            string.Create(CultureInfo.InvariantCulture, $"{position.CreatedAtUtc.Ticks}.{position.Id}")));

    /// <summary>Reads a cursor; false when it is not one this ACME Server issued.</summary>
    public static bool TryDecode(string cursor, out OrdersPosition position)
    {
        position = null!;

        // Strict, as the cursor this ACME Server issues is: a padded or spaced spelling is not it.
        if (!StrictBase64Url.TryDecode(cursor, out byte[]? bytes))
        {
            return false;
        }

        string text = Encoding.UTF8.GetString(bytes);

        int dot = text.IndexOf('.', StringComparison.Ordinal);

        // Stryker disable once Equality: a cursor that starts with '.' has no digits before it, which long.TryParse refuses below
        if (dot <= 0
            || dot == text.Length - 1
            || !long.TryParse(text.AsSpan(0, dot), NumberStyles.None, CultureInfo.InvariantCulture, out long ticks)
            || ticks > DateTime.MaxValue.Ticks)
        {
            return false;
        }

        position = new OrdersPosition(new DateTime(ticks, DateTimeKind.Utc), text[(dot + 1)..]);

        return true;
    }
}
