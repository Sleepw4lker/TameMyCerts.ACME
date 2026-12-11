namespace TameMyCerts.Acme.Domain.Directory;

/// <summary>
/// The Published Templates that became or ceased to be Servable between two views of the catalog:
/// the state change of the third kind ADR 0009 audits, since discovery makes a template gaining
/// Enroll reachable over HTTP without anyone touching this server (ADR 0050).
/// </summary>
public static class PublishedTemplateTransitions
{
    /// <summary>
    /// Judges two views of the Certification Authorities and compares them as
    /// <see cref="Between(DiscoveryView, DiscoveryView)"/> does.
    /// </summary>
    public static IReadOnlyList<PublishedTemplateTransition> Between(
        IReadOnlyList<CertificationAuthority> before,
        IReadOnlyList<CertificationAuthority> after) =>
        Between(Judged(before), Judged(after));

    /// <summary>
    /// Compares two views Published Template by Published Template — the Certification Authority by its name, the
    /// Certificate Template by its OID, which identifies it (ADR 0063) —
    /// and reports each Published Template that is Servable in exactly one of them — with the defect
    /// that stops it in the later view, or, for one the later view no longer holds at all, the
    /// defect that says so. Ordered by Certification Authority and Certificate Template.
    /// </summary>
    public static IReadOnlyList<PublishedTemplateTransition> Between(DiscoveryView before, DiscoveryView after)
    {
        Dictionary<string, JudgedPublishedTemplate> previous = PublishedTemplatesOf(before);
        Dictionary<string, JudgedPublishedTemplate> current = PublishedTemplatesOf(after);
        List<PublishedTemplateTransition> transitions = [];

        foreach ((string key, JudgedPublishedTemplate held) in current)
        {
            bool wasServable = previous.TryGetValue(key, out JudgedPublishedTemplate? earlier) && earlier.IsServable;

            if (held.IsServable != wasServable)
            {
                transitions.Add(new PublishedTemplateTransition(held.Published, held.Template.MajorRevision, held.Defect));
            }
        }

        HashSet<string> currentAuthorities = new(after.CertificationAuthorities.Select(ca => ca.Name), StringComparer.OrdinalIgnoreCase);

        foreach ((string key, JudgedPublishedTemplate held) in previous)
        {
            if (!current.ContainsKey(key) && held.IsServable)
            {
                transitions.Add(new PublishedTemplateTransition(
                    held.Published,
                    held.Template.MajorRevision,
                    currentAuthorities.Contains(held.CertificationAuthority.Name)
                        ? ServabilityDefect.CertificateTemplateNotPublished
                        : ServabilityDefect.CertificationAuthorityNotFound));
            }
        }

        return Ordered(transitions);
    }

    /// <summary>
    /// Judges two views of the Certification Authorities and compares them as
    /// <see cref="NewlyPublishedNotServable(DiscoveryView, DiscoveryView)"/> does.
    /// </summary>
    public static IReadOnlyList<PublishedTemplateDefect> NewlyPublishedNotServable(
        IReadOnlyList<CertificationAuthority> before,
        IReadOnlyList<CertificationAuthority> after) =>
        NewlyPublishedNotServable(Judged(before), Judged(after));

    /// <summary>
    /// The Published Templates the later view holds and the earlier one did not, that are not
    /// Servable, each with the defect that stops it. A Published Template that was never Servable has no
    /// transition to audit, so this is the one moment its defect is reported unasked: the Diagnostic
    /// Log records it, and the Readiness Report carries it for as long as it lasts. Ordered by
    /// Certification Authority and Certificate Template.
    /// </summary>
    public static IReadOnlyList<PublishedTemplateDefect> NewlyPublishedNotServable(DiscoveryView before, DiscoveryView after)
    {
        Dictionary<string, JudgedPublishedTemplate> previous = PublishedTemplatesOf(before);
        List<PublishedTemplateDefect> defects = [];

        foreach ((string key, JudgedPublishedTemplate held) in PublishedTemplatesOf(after))
        {
            if (!previous.ContainsKey(key) && held.Defect is ServabilityDefect defect)
            {
                defects.Add(new PublishedTemplateDefect(held.Published, defect));
            }
        }

        return
        [
            .. defects
                .OrderBy(defect => defect.Published.CertificationAuthorityName, StringComparer.OrdinalIgnoreCase)
                .ThenBy(defect => defect.Published.CertificateTemplateName, StringComparer.OrdinalIgnoreCase),
        ];
    }

    private static IReadOnlyList<PublishedTemplateTransition> Ordered(List<PublishedTemplateTransition> transitions) =>
    [
        .. transitions
            .OrderBy(transition => transition.Published.CertificationAuthorityName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(transition => transition.Published.CertificateTemplateName, StringComparer.OrdinalIgnoreCase),
    ];

    /// <summary>
    /// Every Published Template of the view, keyed by the Certification Authority's name, case-insensitively,
    /// and the Certificate Template's OID. A template that cannot be told apart by its OID is keyed
    /// by its name instead: it is not Servable either way, and must not be merged with another.
    /// </summary>
    private static Dictionary<string, JudgedPublishedTemplate> PublishedTemplatesOf(DiscoveryView view)
    {
        Dictionary<string, JudgedPublishedTemplate> heldTemplates = new(StringComparer.OrdinalIgnoreCase);

        foreach (JudgedPublishedTemplate published in view.PublishedTemplates)
        {
            CertificateTemplate template = published.Template;
            string templateKey = template.IsIdentifiable ? "oid:" + template.Oid : "cn:" + template.Name;

            heldTemplates[published.CertificationAuthority.Name + "\n" + templateKey] = published;
        }

        return heldTemplates;
    }

    /// <summary>A view of the Certification Authorities judged on its own, as the comparison reads it.</summary>
    private static DiscoveryView Judged(IReadOnlyList<CertificationAuthority> certificationAuthorities) =>
        new(certificationAuthorities, ExtendedKeyUsageNames.BuiltIn);
}

/// <summary>
/// One Published Template changing state: Servable now when <paramref name="Defect"/> is null,
/// no longer Servable for that reason otherwise.
/// </summary>
/// <param name="Published">The Published Template, spelled as the view that holds it spells it.</param>
/// <param name="TemplateRevision">The Certificate Template's Template Revision in that view.</param>
/// <param name="Defect">What stops it now; null when it became Servable.</param>
public sealed record PublishedTemplateTransition(PublishedTemplate Published, int TemplateRevision, ServabilityDefect? Defect)
{
    /// <summary>Whether the Published Template became Servable, rather than ceased to be.</summary>
    public bool BecameServable => Defect is null;
}

/// <summary>
/// One Published Template that is not Servable, with the defect that stops it: what is reported
/// about a Published Template when it first appears in a view, since it will never have a transition to audit.
/// </summary>
/// <param name="Published">The Published Template, spelled as the view that holds it spells it.</param>
/// <param name="Defect">What stops it.</param>
public sealed record PublishedTemplateDefect(PublishedTemplate Published, ServabilityDefect Defect);
