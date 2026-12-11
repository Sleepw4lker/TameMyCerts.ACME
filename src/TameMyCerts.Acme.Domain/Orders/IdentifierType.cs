namespace TameMyCerts.Acme.Domain.Orders;

/// <summary>The Identifier types the ACME Server certifies. Each member's lowercase name is its wire value.</summary>
public enum IdentifierType
{
    /// <summary>A DNS name (RFC 8555 §9.7.7).</summary>
    Dns,

    /// <summary>An IP address (RFC 8738), which no public Certification Authority will certify.</summary>
    Ip,
}
