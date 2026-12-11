namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>
/// What a Certification Authority that answered the Connect-Only Probe said about the Certificate
/// Templates it has loaded (ADR 0061).
/// </summary>
/// <param name="LoadedTemplates">
/// The OID of every Certificate Template the Certification Authority has loaded, as it pairs each
/// name with one in <c>CR_PROP_TEMPLATES</c> (ADR 0063); null when the list could not be read, in
/// which case the directory's list stands. A loaded template it gives no OID for is not among
/// them, and so counts as not loaded.
/// </param>
/// <param name="TemplatesUnreadable">Why the list could not be read; null when it was.</param>
public sealed record CertificationAuthorityProbe(IReadOnlySet<string>? LoadedTemplates, string? TemplatesUnreadable);
