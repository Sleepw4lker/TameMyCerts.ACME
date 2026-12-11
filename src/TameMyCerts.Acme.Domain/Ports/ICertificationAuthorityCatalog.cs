using TameMyCerts.Acme.Domain.Directory;

namespace TameMyCerts.Acme.Domain.Ports;

/// <summary>
/// The ACME Server's current view of the Certification Authorities available to it, and of the
/// Certificate Templates each one offers.
/// </summary>
/// <remarks>
/// The catalog supplies facts only. Whether a Published Template is Servable, and which Certificate
/// Templates are offered as Profiles, is judged above it, in the <see cref="Directory.DiscoveryView"/>.
/// </remarks>
public interface ICertificationAuthorityCatalog
{
    /// <summary>The last known good view. Never null, possibly empty.</summary>
    IReadOnlyList<CertificationAuthority> CertificationAuthorities { get; }

    /// <summary>
    /// The names extended key usages go by: the built-in table, and the custom Application Policies
    /// the forest defines when the view was read. The built-in table alone unless a catalog knows more.
    /// </summary>
    ExtendedKeyUsageNames ExtendedKeyUsageNames => Directory.ExtendedKeyUsageNames.BuiltIn;

    /// <summary>
    /// The view judged: every Published Template with its Servability, the Profiles and the template
    /// selection table, and what was read with the view. Judged afresh from
    /// <see cref="CertificationAuthorities"/> on every read unless a catalog keeps the view it judged
    /// when the view changed, as discovery does.
    /// </summary>
    DiscoveryView DiscoveryView => new(CertificationAuthorities, ExtendedKeyUsageNames);
}
