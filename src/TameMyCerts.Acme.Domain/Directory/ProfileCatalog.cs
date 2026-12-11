using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Ports;

namespace TameMyCerts.Acme.Domain.Directory;

/// <summary>
/// The Certificate Templates the directory offers as Profiles, and the Certification Authorities
/// each is served through, as the current <see cref="DiscoveryView"/> judged them.
/// </summary>
/// <remarks>
/// Each member reads the view in place when it is asked, so two members read one after the other may
/// answer from two views. A caller that needs more than one answer for one operation (one request,
/// one Readiness Report, one work unit run) takes <see cref="Current"/> once and reads only that.
/// </remarks>
public sealed class ProfileCatalog(ICertificationAuthorityCatalog catalog)
{
    /// <summary>The view discovery last judged.</summary>
    public DiscoveryView Current => catalog.DiscoveryView;

    /// <inheritdoc cref="DiscoveryView.OffersNoProfile"/>
    public bool OffersNoProfile => Current.OffersNoProfile;

    /// <inheritdoc cref="DiscoveryView.Offered"/>
    public IReadOnlyList<Profile> Offered => Current.Offered;

    /// <inheritdoc cref="DiscoveryView.ServableTemplates"/>
    public IReadOnlyList<CertificateTemplate> ServableTemplates => Current.ServableTemplates;

    /// <inheritdoc cref="DiscoveryView.SelectionTable"/>
    public TemplateSelectionTable SelectionTable => Current.SelectionTable;

    /// <inheritdoc cref="DiscoveryView.ExtendedKeyUsageNames"/>
    public ExtendedKeyUsageNames ExtendedKeyUsageNames => Current.ExtendedKeyUsageNames;

    /// <inheritdoc cref="DiscoveryView.Resolve(string)"/>
    public ProfileResolution Resolve(string name) => Current.Resolve(name);

    /// <inheritdoc cref="DiscoveryView.ResolveOid(string)"/>
    public ProfileResolution ResolveOid(string certificateTemplateOid) => Current.ResolveOid(certificateTemplateOid);

    /// <inheritdoc cref="DiscoveryView.StandingOf(IssuanceRecord)"/>
    public TemplateStanding StandingOf(IssuanceRecord record) => Current.StandingOf(record);

    /// <inheritdoc cref="DiscoveryView.StandingOf(string, KeyShape, IReadOnlySet{string}, bool)"/>
    public TemplateStanding StandingOf(
        string certificateTemplateOid,
        KeyShape key,
        IReadOnlySet<string> requestedExtendedKeyUsages,
        bool profileNamed) =>
        Current.StandingOf(certificateTemplateOid, key, requestedExtendedKeyUsages, profileNamed);

    /// <inheritdoc cref="DiscoveryView.PublishersOf(string)"/>
    public IReadOnlyList<string> PublishersOf(string certificateTemplateOid) => Current.PublishersOf(certificateTemplateOid);
}
