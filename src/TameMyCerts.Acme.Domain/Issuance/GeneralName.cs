namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>
/// One entry of a subject alternative name extension (RFC 5280 §4.2.1.6), read as far as an
/// Identifier could be made of it.
/// </summary>
/// <param name="Kind">Which kind of name the entry is.</param>
/// <param name="Value">
/// The DNS name as written, or the IP address in its textual form. Null for a name of another kind,
/// and for an IP address that is neither 4 nor 16 bytes, which is an address of no family.
/// </param>
public sealed record GeneralName(GeneralNameKind Kind, string? Value);
