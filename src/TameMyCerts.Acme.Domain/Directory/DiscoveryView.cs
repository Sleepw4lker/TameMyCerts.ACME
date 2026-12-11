using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Ports;

namespace TameMyCerts.Acme.Domain.Directory;

/// <summary>
/// What discovery last judged: the Certification Authorities with their Certificate Templates, each
/// Published Template with its Servability, the Profiles and the template selection table they make,
/// and what was read with them. Built whole each time discovery judges, after a directory refresh or
/// when a Certification Authority's answer changes, and replaced as a whole; never changed in place.
/// </summary>
/// <remarks>
/// <para>
/// Every reader that needs more than one fact from discovery takes one view and reads them all from
/// it, so that no answer it gives mixes two refreshes: a Readiness Report whose count, templates and
/// verdict are those of one view, and a finalization whose template and Certification Authorities
/// are too.
/// </para>
/// <para>
/// A Certificate Template is one Active Directory object however many Certification Authorities
/// publish it, and it is a Profile when at least one of its Published Templates is Servable (ADR
/// 0061): a Certification Authority that does not let the Enrollment Identity request certificates
/// takes nothing away from the template as long as another one does. A client names a template by
/// its <c>cn</c>, matched case-insensitively, and is handed the view's own spelling so that one
/// template has one name on the wire. Everything the ACME Server remembers a template by, an Order
/// or an Issuance Record, is looked up by its OID instead (ADR 0063).
/// </para>
/// </remarks>
public sealed record DiscoveryView
{
    private readonly IReadOnlyList<Publication> _publications;
    private readonly Dictionary<string, List<string>> _publishers;
    private readonly Lazy<TemplateSelectionTable> _selection;

    /// <summary>Judges a view of the Certification Authorities, as the names extended key usages go by in it.</summary>
    /// <param name="certificationAuthorities">The Certification Authorities, with their answers laid over the directory's copy.</param>
    /// <param name="extendedKeyUsageNames">The names extended key usages go by when the view was read.</param>
    public DiscoveryView(IReadOnlyList<CertificationAuthority> certificationAuthorities, ExtendedKeyUsageNames extendedKeyUsageNames)
    {
        CertificationAuthorities = certificationAuthorities;
        ExtendedKeyUsageNames = extendedKeyUsageNames;
        PublishedTemplates =
        [
            .. certificationAuthorities.SelectMany(certificationAuthority => certificationAuthority.CertificateTemplates
                .Select(template => new JudgedPublishedTemplate(
                    certificationAuthority,
                    template,
                    Servability.DefectOf(certificationAuthority, template)))),
        ];
        _publications = PublicationsOf(certificationAuthorities);
        _publishers = PublishersByOid(certificationAuthorities, PublishedTemplates);
        ServableTemplates =
        [
            .. _publications
                .Where(publication => publication.Defect is null)
                .Select(publication => publication.Template)
                .OrderBy(template => template.Name, StringComparer.OrdinalIgnoreCase),
        ];
        Offered = [.. ServableTemplates.Select(Profile.Of)];
        _selection = new(() => TemplateSelectionTable.Of(ServableTemplates, extendedKeyUsageNames));
    }

    /// <summary>The view before discovery has judged anything: nothing read, nothing offered.</summary>
    public static DiscoveryView Empty { get; } = new([], ExtendedKeyUsageNames.BuiltIn);

    /// <summary>The Certification Authorities, with their answers laid over the directory's copy. Never null, possibly empty.</summary>
    public IReadOnlyList<CertificationAuthority> CertificationAuthorities { get; }

    /// <summary>
    /// The names extended key usages go by: the built-in table, and the custom Application Policies
    /// the forest defined when the view was read.
    /// </summary>
    public ExtendedKeyUsageNames ExtendedKeyUsageNames { get; }

    /// <summary>Every Published Template, in the order the view names them, each with what stops it being served.</summary>
    public IReadOnlyList<JudgedPublishedTemplate> PublishedTemplates { get; }

    /// <summary>
    /// How many Published Templates are Servable: what the service start event records and what the
    /// readiness report publishes, counted the same way in both.
    /// </summary>
    public int ServableCount => PublishedTemplates.Count(published => published.IsServable);

    /// <summary>
    /// Whether the view offers no Profile at all: no Published Template is Servable, or the view holds
    /// nothing. The one fact the directory's availability and the Readiness Report's verdict are both
    /// decided on (ADR 0055).
    /// </summary>
    public bool OffersNoProfile => ServableTemplates.Count is 0;

    /// <summary>Every Profile the view offers, ordered by name.</summary>
    public IReadOnlyList<Profile> Offered { get; }

    /// <summary>
    /// Every Certificate Template with a Servable Published Template, once each, ordered by name:
    /// the candidates when a client names no Profile.
    /// </summary>
    public IReadOnlyList<CertificateTemplate> ServableTemplates { get; }

    /// <summary>Where every request that names no Profile lands, computed from the Servable templates of this view.</summary>
    public TemplateSelectionTable SelectionTable => _selection.Value;

    /// <summary>When the view was read from Active Directory; null until the first success.</summary>
    public DateTimeOffset? LastRefreshedAt { get; init; }

    /// <summary>
    /// The <see cref="TimeProvider.GetTimestamp"/> taken with <see cref="LastRefreshedAt"/>, which the
    /// view's age is measured from with <see cref="TimeProvider.GetElapsedTime(long)"/>: monotonic, so
    /// that a clock set back neither hides a stale view nor makes its age negative.
    /// <see cref="LastRefreshedAt"/> is what the view's time is shown as. Meaningless while that is null.
    /// </summary>
    public long LastRefreshedTimestamp { get; init; }

    /// <summary>When a refresh was last tried, whether or not it produced this view.</summary>
    public DateTimeOffset? LastAttemptedAt { get; init; }

    /// <summary>
    /// Why the last refresh could not read Active Directory, and since when the refreshes have
    /// failed; null when the last one read it, and before the first.
    /// </summary>
    public DiscoveryRefreshFailure? RefreshFailure { get; init; }

    /// <summary>
    /// The Enrollment Identity as the directory named it when the view was read
    /// (<c>DOMAIN\sAMAccountName</c>), which the Enroll check was evaluated as; null when the
    /// directory could not say and the process token stood in, and until the first view.
    /// </summary>
    public string? EnrollmentIdentityAccount { get; init; }

    /// <summary>
    /// The SID of <see cref="EnrollmentIdentityAccount"/>, in its string form: the identity the
    /// directory object was read by; null whenever the account is.
    /// </summary>
    public string? EnrollmentIdentitySid { get; init; }

    /// <summary>
    /// Why the directory could not say who the ACME Server is bound as when the view was read; null
    /// when it could, and until the first view.
    /// </summary>
    public string? EnrollmentIdentityUnresolved { get; init; }

    /// <summary>
    /// What the host's certificate store held when the view was read, as
    /// <see cref="IRequestAgentCertificateStore.ReadCandidates"/> described it: the pool every
    /// Request Agent Certificate is selected from. Empty until the first view, and when the store
    /// could not be read.
    /// </summary>
    public IReadOnlyList<RequestAgentCertificate> RequestAgentCandidates { get; init; } = [];

    /// <summary>
    /// Why the host's certificate store could not be read when the view was read, which left
    /// <see cref="RequestAgentCandidates"/> empty; null when it could be read, and until the first view.
    /// </summary>
    public string? RequestAgentStoreFailure { get; init; }

    /// <summary>
    /// The same view judged again over other Certification Authorities: what the Certification
    /// Authorities answered changed, and everything read with the view stays as it was.
    /// </summary>
    public DiscoveryView Over(IReadOnlyList<CertificationAuthority> certificationAuthorities) =>
        new(certificationAuthorities, ExtendedKeyUsageNames)
        {
            LastRefreshedAt = LastRefreshedAt,
            LastRefreshedTimestamp = LastRefreshedTimestamp,
            LastAttemptedAt = LastAttemptedAt,
            RefreshFailure = RefreshFailure,
            EnrollmentIdentityAccount = EnrollmentIdentityAccount,
            EnrollmentIdentitySid = EnrollmentIdentitySid,
            EnrollmentIdentityUnresolved = EnrollmentIdentityUnresolved,
            RequestAgentCandidates = RequestAgentCandidates,
            RequestAgentStoreFailure = RequestAgentStoreFailure,
        };

    /// <summary>Looks a Profile name up among every Certificate Template any Certification Authority publishes.</summary>
    public ProfileResolution Resolve(string name) =>
        Resolution(_publications.FirstOrDefault(candidate => string.Equals(candidate.Template.Name, name, StringComparison.OrdinalIgnoreCase)));

    /// <summary>
    /// Looks a Certificate Template up by the OID an Order remembers it by, among every Certificate
    /// Template any Certification Authority publishes, under whatever name it carries now.
    /// </summary>
    public ProfileResolution ResolveOid(string certificateTemplateOid) =>
        Resolution(_publications.FirstOrDefault(candidate => HasOid(candidate.Template, certificateTemplateOid)));

    /// <summary>Where the Certificate Template of an Issuance Record stands in this view, for the request the record keeps.</summary>
    public TemplateStanding StandingOf(IssuanceRecord record) =>
        StandingOf(record.CertificateTemplateOid, record.RequestedKey(), record.RequestedExtendedKeyUsageSet(), record.ProfileNamed);

    /// <summary>
    /// Where a Certificate Template stands in this view, for a certificate issued from it for this
    /// request. The template is looked up among everything any Certification Authority publishes,
    /// Servable or not: it is one Active Directory object, so its Template Revision is the same
    /// wherever it is published, and a template that has lost Enroll still says whether its
    /// certificates are stale. Looked up by OID, which identifies the template (ADR 0063); one whose
    /// OID another template shares is not found, since which of the two the certificates came from
    /// cannot be told.
    /// </summary>
    /// <remarks>
    /// A renewal moves to a successor when a Servable template names this one in its Superseded
    /// Templates list and choosing a template for the same request now, against the Servable
    /// templates, chooses a template that names this one (ADR 0062). The choice is
    /// <see cref="CertificateTemplateSelection.Select(IReadOnlyList{CertificateTemplate}, KeyShape, IReadOnlySet{string}, bool)"/>
    /// itself, never a copy of its rules, so that a holder is advised to renew only towards a
    /// template a renewal is actually issued from: a refusal is not another template, a named
    /// Profile chooses its own template again, and a third template the choice would now land on,
    /// one that does not name this one, is no successor. The same choice says whether a renewal
    /// would be issued at all, which a Template Revision increment needs too: a template whose key
    /// settings were tightened in place advises no holder towards a refusal (ADR 0012).
    /// </remarks>
    /// <param name="certificateTemplateOid">The OID of the template the certificate was issued from.</param>
    /// <param name="key">The kind of key the certificate was requested for.</param>
    /// <param name="requestedExtendedKeyUsages">The extended key usages the CSR asked for; empty when it asked for none.</param>
    /// <param name="profileNamed">Whether the Order named a Profile.</param>
    public TemplateStanding StandingOf(
        string certificateTemplateOid,
        KeyShape key,
        IReadOnlySet<string> requestedExtendedKeyUsages,
        bool profileNamed)
    {
        CertificateTemplate? live = _publications
            .Select(publication => publication.Template)
            .FirstOrDefault(template => template.IsIdentifiable && HasOid(template, certificateTemplateOid));

        CertificateTemplate? renewal = RenewalTemplate(ServableTemplates, certificateTemplateOid, key, requestedExtendedKeyUsages, profileNamed);

        return new(
            live,
            renewal is not null && renewal.Supersedes(certificateTemplateOid),
            RenewalSelected: renewal is not null);
    }

    /// <summary>
    /// The names of the Certification Authorities on which a Certificate Template is Servable, in
    /// view order: those a submission against it may go to. A Certification Authority that
    /// publishes the template and does not let the Enrollment Identity request certificates is
    /// not among them (ADR 0061).
    /// </summary>
    public IReadOnlyList<string> PublishersOf(string certificateTemplateOid) =>
        _publishers.TryGetValue(certificateTemplateOid, out List<string>? publishers) ? publishers : [];

    private static ProfileResolution Resolution(Publication? publication)
    {
        if (publication is null)
        {
            return ProfileResolution.Unknown;
        }

        return publication.Defect is ServabilityDefect defect
            ? ProfileResolution.NotServable(publication.Template, defect)
            : ProfileResolution.Servable(publication.Template);
    }

    /// <summary>
    /// Every published Certificate Template once, with the Certification Authorities publishing it,
    /// in the order the view first names each template, and what stops it being a Profile. Grouped
    /// by name, which is what the Certification Authorities list it by and which one view holds once
    /// per template; grouping by OID would merge two templates that share one into a single Profile.
    /// </summary>
    private static List<Publication> PublicationsOf(IReadOnlyList<CertificationAuthority> certificationAuthorities)
    {
        Dictionary<string, List<CertificationAuthority>> byName = new(StringComparer.OrdinalIgnoreCase);
        List<(CertificateTemplate Template, List<CertificationAuthority> Publishers)> publications = [];

        foreach (CertificationAuthority certificationAuthority in certificationAuthorities)
        {
            foreach (CertificateTemplate template in certificationAuthority.CertificateTemplates)
            {
                if (!byName.TryGetValue(template.Name, out List<CertificationAuthority>? publishers))
                {
                    publishers = [];
                    byName.Add(template.Name, publishers);
                    publications.Add((template, publishers));
                }

                publishers.Add(certificationAuthority);
            }
        }

        return
        [
            .. publications.Select(publication => new Publication(
                publication.Template,
                Servability.DefectOf(publication.Publishers, publication.Template))),
        ];
    }

    /// <summary>
    /// The Certification Authorities each Certificate Template OID is Servable on, in view order, each
    /// Certification Authority once however many of its Published Templates carry the OID.
    /// </summary>
    private static Dictionary<string, List<string>> PublishersByOid(
        IReadOnlyList<CertificationAuthority> certificationAuthorities,
        IReadOnlyList<JudgedPublishedTemplate> publishedTemplates)
    {
        Dictionary<string, List<string>> publishers = new(StringComparer.Ordinal);

        foreach (CertificationAuthority certificationAuthority in certificationAuthorities)
        {
            IEnumerable<string> servableOids = publishedTemplates
                .Where(published => ReferenceEquals(published.CertificationAuthority, certificationAuthority) && published.IsServable)
                .Select(published => published.Template.Oid)
                .Distinct(StringComparer.Ordinal);

            foreach (string oid in servableOids)
            {
                if (!publishers.TryGetValue(oid, out List<string>? names))
                {
                    names = [];
                    publishers.Add(oid, names);
                }

                names.Add(certificationAuthority.Name);
            }
        }

        return publishers;
    }

    /// <summary>
    /// The template that choosing one for the request again, as finalization would now, selects, or
    /// null when the renewal would be refused. A named Profile has only its own template as
    /// candidate, and only while it is Servable, as at finalization.
    /// </summary>
    private static CertificateTemplate? RenewalTemplate(
        IReadOnlyList<CertificateTemplate> servable,
        string certificateTemplateOid,
        KeyShape key,
        IReadOnlySet<string> requestedExtendedKeyUsages,
        bool profileNamed)
    {
        IReadOnlyList<CertificateTemplate> candidates = profileNamed
            ? [.. servable.Where(template => HasOid(template, certificateTemplateOid))]
            : servable;

        return CertificateTemplateSelection.Select(candidates, key, requestedExtendedKeyUsages, profileNamed).Template;
    }

    private static bool HasOid(CertificateTemplate template, string certificateTemplateOid) =>
        string.Equals(template.Oid, certificateTemplateOid, StringComparison.Ordinal);

    /// <summary>One Certificate Template, and what stops it being a Profile across the Certification Authorities publishing it.</summary>
    private sealed record Publication(CertificateTemplate Template, ServabilityDefect? Defect);
}
