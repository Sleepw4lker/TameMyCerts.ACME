using System.Diagnostics.CodeAnalysis;

namespace TameMyCerts.Acme.Domain.Orders;

/// <summary>
/// The certificate identifier a renewal information query carries in its path (RFC 9773 §4.1):
/// the base64url of the certificate's authority key identifier, a dot, and the base64url of the
/// content octets of its serial number, neither padded.
/// </summary>
/// <remarks>
/// Both coordinates come out as uppercase hex, which is how the Issuance Record holds them: the
/// serial number as the platform prints it, content octets and all, so a leading zero octet the
/// DER encoding needed is part of the value on both sides.
/// </remarks>
/// <param name="IssuerKeyIdentifier">The key identifier of the issuer, uppercase hex.</param>
/// <param name="SerialNumber">The serial number's content octets, uppercase hex.</param>
public sealed record RenewalInformationCertificateId(string IssuerKeyIdentifier, string SerialNumber)
{
    /// <summary>Parses a certificate identifier from a renewal information path; false when it is not one.</summary>
    public static bool TryParse(string certificateId, [NotNullWhen(true)] out RenewalInformationCertificateId? id)
    {
        id = null;

        // Nothing longer can name a certificate this ACME Server issued, so it is refused before
        // anything is decoded rather than after.
        if (certificateId.Length > Order.MaximumReplacesLength)
        {
            return false;
        }

        int separator = certificateId.IndexOf('.');

        // Stryker disable once Equality: a '.' at the start leaves an empty first part, which is refused below; and a second '.' is looked for after the first, so it is never at 0
        if (separator < 0 || certificateId.IndexOf('.', separator + 1) >= 0)
        {
            return false;
        }

        if (!TryDecode(certificateId.AsSpan(0, separator), out string? issuerKeyIdentifier)
            || !TryDecode(certificateId.AsSpan(separator + 1), out string? serialNumber))
        {
            return false;
        }

        id = new RenewalInformationCertificateId(issuerKeyIdentifier, serialNumber);
        return true;
    }

    private static bool TryDecode(ReadOnlySpan<char> part, [NotNullWhen(true)] out string? hex)
    {
        // RFC 9773 §4.1: trailing '=' MUST be stripped, and RFC 7515 allows no whitespace.
        if (part.IsEmpty || !StrictBase64Url.TryDecode(part, out byte[]? bytes))
        {
            hex = null;
            return false;
        }

        hex = Convert.ToHexString(bytes);
        return true;
    }
}
