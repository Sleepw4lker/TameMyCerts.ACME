namespace TameMyCerts.Acme.Domain.Directory;

/// <summary>
/// One Published Template as a <see cref="DiscoveryView"/> judged it: the Certification Authority,
/// the Certificate Template it publishes, and what stops the pair being served.
/// </summary>
/// <param name="CertificationAuthority">The Certification Authority, with its answers laid over the directory's copy.</param>
/// <param name="Template">The Certificate Template as that Certification Authority publishes it.</param>
/// <param name="Defect">What stops the Published Template being served; null when it is Servable.</param>
public sealed record JudgedPublishedTemplate(
    CertificationAuthority CertificationAuthority,
    CertificateTemplate Template,
    ServabilityDefect? Defect)
{
    /// <summary>Whether the Published Template is Servable.</summary>
    public bool IsServable => Defect is null;

    /// <summary>The Published Template by its names and OID, as the audit trail names it.</summary>
    public PublishedTemplate Published => new(CertificationAuthority.Name, Template.Name, Template.Oid);
}
