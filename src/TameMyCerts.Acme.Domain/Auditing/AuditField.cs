namespace TameMyCerts.Acme.Domain.Auditing;

/// <summary>
/// One named field of an Audit Event's payload.
/// </summary>
/// <remarks>
/// ADR 0023: fields are named and typed rather than flattened into prose, so that a collector can
/// filter on the certificate serial or the Account thumbprint instead of running a regular
/// expression over a sentence.
/// </remarks>
public sealed record AuditField(string Name, string Value);
