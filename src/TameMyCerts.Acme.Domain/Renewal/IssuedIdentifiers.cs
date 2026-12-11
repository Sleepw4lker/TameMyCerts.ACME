namespace TameMyCerts.Acme.Domain.Renewal;

/// <summary>A certificate this ACME Server issued and that was not revoked, as far as its Identifiers can renew another's.</summary>
/// <param name="Identifiers">Its Identifiers, as <c>Identifier.Join</c> wrote them.</param>
/// <param name="SerialNumber">Its serial number, uppercase hex.</param>
/// <param name="IssuedAtUtc">When it was issued.</param>
public sealed record IssuedIdentifiers(string Identifiers, string SerialNumber, DateTime IssuedAtUtc);
