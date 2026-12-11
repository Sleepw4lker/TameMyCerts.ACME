using TameMyCerts.Acme.Domain.Directory;

namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>
/// Chooses the Certificate Template a CSR is submitted under, from the candidates the Order
/// allows: the Profile it named, or every Servable template when it named none (ADR 0050).
/// </summary>
/// <remarks>
/// <para>
/// A filter, a tiered match and no guess. A Profile fixes the template, so only the key is checked
/// against it: the Certification Authority issues with the template's extended key usages whatever
/// the CSR asks for, and the administrator who published the template decided what it is for.
/// </para>
/// <para>
/// Without a Profile, a candidate must accept the CSR's key, and a candidate another remaining
/// candidate names in its Superseded Templates list drops out (ADR 0062) when that successor offers
/// one of the sets of usages the request is served by, before anything else is weighed, so that
/// publishing a successor next to the template it replaces moves onto it the clients it can serve,
/// and leaves the others where they were. That holds only when the request then lands on the
/// successor, or on a successor further down its chain: if it would land on a third template, a
/// tie or a refusal instead, the Superseded Template stays and the request is decided as though no
/// template named another. What is left is matched on the extended key usages the CSR asks for, where a CSR asking for none
/// is taken as asking for Server Authentication, the use ACME exists for. "Only" always means
/// exactly that set: Server Authentication is served by a template offering exactly it, then by one
/// offering exactly Server and Client Authentication; Server and Client Authentication the other
/// way round; any other set only by a template offering exactly the same set. The first tier with
/// a match decides. One match is the choice and several are a refusal, because nothing in a CSR
/// says which of two templates that both fit the client meant and a guess would issue a
/// certificate the administrator never intended for it. Any Purpose is not matched specially: no
/// template naming it is Servable.
/// </para>
/// <para>
/// Nothing here judges the key beyond what picking a template needs: no size cap and no weak-key
/// check of this ACME Server's own. If a template accepts a key, the key is accepted (ADR 0041).
/// </para>
/// </remarks>
public static class CertificateTemplateSelection
{
    private static readonly string[] s_serverOnly = [ExtendedKeyUsageNames.ServerAuthentication];
    private static readonly string[] s_serverAndClient = [ExtendedKeyUsageNames.ServerAuthentication, ExtendedKeyUsageNames.ClientAuthentication];

    /// <summary>
    /// The one candidate that accepts the CSR, or why none can be chosen.
    /// </summary>
    /// <param name="candidates">The Servable Certificate Templates the Order allows, at least one.</param>
    /// <param name="request">The CSR, for its key and the extended key usages it asks for.</param>
    /// <param name="profileNamed">
    /// Whether the Order named a Profile, in which case <paramref name="candidates"/> is that one
    /// template and only the key is checked.
    /// </param>
    public static CertificateTemplateSelectionResult Select(
        IReadOnlyList<CertificateTemplate> candidates,
        CertificateSigningRequest request,
        bool profileNamed = false) =>
        Select(candidates, request.Key, request.RequestedExtendedKeyUsages, profileNamed);

    /// <summary>
    /// The same choice for a key and a set of requested extended key usages, without a CSR: what
    /// the selection table enumerates (a sample key of each class, each set of usages), so that it
    /// can never hold a second copy of the rules.
    /// </summary>
    /// <param name="candidates">The Servable Certificate Templates the Order allows, at least one.</param>
    /// <param name="key">The kind of key the CSR is for.</param>
    /// <param name="requestedExtendedKeyUsages">The extended key usages the CSR asks for; empty when it asks for none.</param>
    /// <param name="profileNamed">Whether the Order named a Profile, in which case only the key is checked.</param>
    public static CertificateTemplateSelectionResult Select(
        IReadOnlyList<CertificateTemplate> candidates,
        KeyShape key,
        IReadOnlySet<string> requestedExtendedKeyUsages,
        bool profileNamed = false)
    {
        List<CertificateTemplate> acceptingKey = [.. candidates.Where(candidate => candidate.Key.Accepts(key))];

        if (acceptingKey.Count is 0)
        {
            string accepted = string.Join(", ", candidates.Select(candidate => candidate.Key.Describe()).Distinct(StringComparer.Ordinal));

            return CertificateTemplateSelectionResult.KeyNotAccepted(
                $"The CSR's key is {key.Describe()}, which {Lacking(candidates)}. Accepted: {accepted}.");
        }

        if (profileNamed)
        {
            return CertificateTemplateSelectionResult.Selected(acceptingKey[0]);
        }

        IReadOnlySet<string> requested = Requested(requestedExtendedKeyUsages);
        string[][] tiers = Tiers(requested);

        // A candidate another candidate supersedes is not one the administrator still means
        // clients to be issued from (ADR 0062), but only for a request the successor serves
        // itself: one whose usage tiers its set is in. It drops out before the tiers are weighed,
        // and a successor that drops out in turn passes the request down the chain. That stands
        // only when the request then lands on a member of the chain of every candidate that
        // dropped out and would otherwise have been chosen or tied, one offering a tier no later
        // than the one chosen: a third template never takes a Superseded Template's clients, and
        // a tie or a refusal is no successor winning. Otherwise they all stay, and the request is
        // decided as though no candidate named another. That also covers templates that name each
        // other: they drop each other, and when none left serves the request, or the request
        // lands outside their chains, they stay.
        List<SupersededCandidate> superseded =
        [
            .. acceptingKey
                .Select(candidate => new SupersededCandidate(
                    candidate,
                    [.. acceptingKey.Where(other => other.Supersedes(candidate.Oid) && TierOf(other, tiers) >= 0)]))
                .Where(candidate => candidate.Successors.Count > 0),
        ];

        if (superseded.Count is 0)
        {
            return Match(acceptingKey, tiers, requestedExtendedKeyUsages, requested, Supersession.None);
        }

        Supersession replaced = new(superseded, Stayed: false, Instead: []);
        List<CertificateTemplate> notSuperseded =
            [.. acceptingKey.Where(candidate => !superseded.Exists(dropped => ReferenceEquals(dropped.Template, candidate)))];
        CertificateTemplateSelectionResult successor = Match(notSuperseded, tiers, requestedExtendedKeyUsages, requested, replaced);

        if (successor.Template is CertificateTemplate chosen
            && superseded.TrueForAll(dropped =>
                !Competes(dropped.Template, chosen, tiers)
                || replaced.ChainOf(dropped.Template).Any(member => ReferenceEquals(member, chosen))))
        {
            return successor;
        }

        IReadOnlyList<string> instead = successor.Template is CertificateTemplate taker ? [taker.Name] : successor.TiedTemplates;

        return Match(acceptingKey, tiers, requestedExtendedKeyUsages, requested, new Supersession(superseded, Stayed: true, instead));
    }

    /// <summary>The tiers in order over these candidates: the first tier with a match decides, one match is the choice and several a refusal.</summary>
    private static CertificateTemplateSelectionResult Match(
        IReadOnlyList<CertificateTemplate> remaining,
        string[][] tiers,
        IReadOnlySet<string> requestedExtendedKeyUsages,
        IReadOnlySet<string> requested,
        Supersession supersession)
    {
        bool fallback = false;

        foreach (string[] tier in tiers)
        {
            List<CertificateTemplate> matching = [.. remaining.Where(candidate => candidate.ExtendedKeyUsages.SetEquals(tier))];

            switch (matching.Count)
            {
                case 0:
                    fallback = true;
                    continue;

                case 1:
                    return CertificateTemplateSelectionResult.Selected(matching[0], fallback, supersession);

                default:
                    string names = string.Join(", ", matching.Select(candidate => $"'{candidate.Name}'"));

                    return CertificateTemplateSelectionResult.Ambiguous(
                        $"More than one profile fits this CSR: {names}. Ask your PKI administrators to resolve it. Until then, " +
                        "name one of them as the profile when placing the Order, which ties the client to it.",
                        [.. matching.Select(candidate => candidate.Name)]);
            }
        }

        return CertificateTemplateSelectionResult.NoMatchingTemplate(NoMatchingDetail(requestedExtendedKeyUsages, requested));
    }

    /// <summary>
    /// Whether a candidate that dropped out would have been chosen or tied had it stayed: it offers
    /// a tier no later than the one the choice was made in.
    /// </summary>
    private static bool Competes(CertificateTemplate dropped, CertificateTemplate chosen, string[][] tiers)
    {
        int tier = TierOf(dropped, tiers);

        return tier >= 0 && tier <= TierOf(chosen, tiers);
    }

    /// <summary>The index of the tier the template's set of usages is, or -1 when it is none of them.</summary>
    private static int TierOf(CertificateTemplate template, string[][] tiers) =>
        Array.FindIndex(tiers, tier => template.ExtendedKeyUsages.SetEquals(tier));

    /// <summary>The usages a request is matched on: what it asks for, or Server Authentication when it asks for none.</summary>
    private static IReadOnlySet<string> Requested(IReadOnlySet<string> requestedExtendedKeyUsages) =>
        requestedExtendedKeyUsages.Count is 0
            ? new HashSet<string>(s_serverOnly, StringComparer.Ordinal)
            : requestedExtendedKeyUsages;

    /// <summary>The sets of extended key usages a template may offer to serve a request for this set, in the order they are tried.</summary>
    private static string[][] Tiers(IReadOnlySet<string> requested) =>
        requested.SetEquals(s_serverOnly) ? [s_serverOnly, s_serverAndClient]
        : requested.SetEquals(s_serverAndClient) ? [s_serverAndClient, s_serverOnly]
        : [[.. requested]];

    private static string NoMatchingDetail(IReadOnlySet<string> asked, IReadOnlySet<string> requested)
    {
        string listed = string.Join(", ", requested.Order(StringComparer.Ordinal));

        if (requested.SetEquals(s_serverOnly))
        {
            string lead = asked.Count is 0
                ? "The CSR asks for no extended key usage, which is taken as Server Authentication."
                : $"The CSR asks for extended key usage {listed}.";

            return $"{lead} No profile offers exactly Server Authentication, or Server and Client Authentication. Ask your PKI administrators which profile to use.";
        }

        if (requested.SetEquals(s_serverAndClient))
        {
            return $"The CSR asks for extended key usage {listed}. No profile offers exactly Server and Client " +
                "Authentication, or Server Authentication. Ask your PKI administrators which profile to use.";
        }

        return $"The CSR asks for extended key usage {listed}. No profile offers exactly these. Ask your PKI administrators for one, " +
            "or have the client stop asking for these usages.";
    }

    /// <summary>How a refusal names what was tried: the one template a Profile named, or the lot.</summary>
    private static string Lacking(IReadOnlyList<CertificateTemplate> candidates) =>
        candidates.Count is 1
            ? $"profile '{candidates[0].Name}' does not accept"
            : "none of the profiles offered accepts";
}

/// <summary>The outcome of choosing a Certificate Template for a CSR.</summary>
public sealed record CertificateTemplateSelectionResult
{
    private CertificateTemplateSelectionResult(
        CertificateTemplate? template,
        CertificateTemplateSelectionOutcome outcome,
        string detail,
        bool fallback = false,
        IReadOnlyList<string>? tiedTemplates = null,
        Supersession? supersession = null)
    {
        Template = template;
        Outcome = outcome;
        Detail = detail;
        Fallback = fallback;
        TiedTemplates = tiedTemplates ?? [];
        Supersession = supersession ?? Supersession.None;
    }

    /// <summary>
    /// What supersession decided on the way to the choice: the candidates it dropped and the
    /// successors that dropped them. What the selection table's warnings are read from, so that
    /// they cannot disagree with the choice. <see cref="Supersession.None"/> unless
    /// <see cref="Outcome"/> is Selected and no Profile was named.
    /// </summary>
    public Supersession Supersession { get; }

    /// <summary>Whether the second tier decided: the template offers the other of the two sets of the first tier's preference. False unless <see cref="Outcome"/> is Selected.</summary>
    public bool Fallback { get; }

    /// <summary>The names of the templates that tie. Empty unless <see cref="Outcome"/> is Ambiguous.</summary>
    public IReadOnlyList<string> TiedTemplates { get; }

    /// <summary>The template chosen. Null unless <see cref="Outcome"/> is <see cref="CertificateTemplateSelectionOutcome.Selected"/>.</summary>
    public CertificateTemplate? Template { get; }

    /// <summary>What happened.</summary>
    public CertificateTemplateSelectionOutcome Outcome { get; }

    /// <summary>Why no template was chosen, in words for the client's user. Empty when one was.</summary>
    public string Detail { get; }

    /// <summary>One template accepts the CSR.</summary>
    public static CertificateTemplateSelectionResult Selected(CertificateTemplate template, bool fallback = false, Supersession? supersession = null) =>
        new(template, CertificateTemplateSelectionOutcome.Selected, string.Empty, fallback, supersession: supersession);

    /// <summary>No candidate accepts the CSR's key.</summary>
    public static CertificateTemplateSelectionResult KeyNotAccepted(string detail) =>
        new(null, CertificateTemplateSelectionOutcome.KeyNotAccepted, detail);

    /// <summary>No Certificate Template offers exactly the extended key usages the CSR asks for, or a fallback the tiers allow.</summary>
    public static CertificateTemplateSelectionResult NoMatchingTemplate(string detail) =>
        new(null, CertificateTemplateSelectionOutcome.NoMatchingTemplate, detail);

    /// <summary>More than one candidate accepts the CSR, and nothing in it says which was meant.</summary>
    public static CertificateTemplateSelectionResult Ambiguous(string detail, IReadOnlyList<string> tiedTemplates) =>
        new(null, CertificateTemplateSelectionOutcome.Ambiguous, detail, tiedTemplates: tiedTemplates);
}

/// <summary>
/// What supersession decided while a Certificate Template was chosen for a request that names no
/// Profile (ADR 0062).
/// </summary>
/// <param name="Superseded">
/// Every candidate that accepts the key and that a candidate serving the request names in its
/// Superseded Templates list, with those successors, in the order of the candidates.
/// </param>
/// <param name="Stayed">
/// Whether they stayed candidates all the same, and the request was decided as though no
/// candidate named another: without them it would have landed outside the chain of one that would
/// otherwise have been chosen or tied, on a third template, a tie or a refusal.
/// </param>
/// <param name="Instead">
/// When they stayed, the template the request would have landed on without them, or the templates
/// that would have tied; empty when nothing would have been chosen, as when templates that name
/// each other leave nothing beside them that serves the request.
/// </param>
public sealed record Supersession(IReadOnlyList<SupersededCandidate> Superseded, bool Stayed, IReadOnlyList<string> Instead)
{
    /// <summary>Nothing superseded: a Profile was named, or no candidate names another.</summary>
    public static Supersession None { get; } = new([], Stayed: false, Instead: []);

    /// <summary>The successors that drop <paramref name="template"/>, or none when no candidate serving the request supersedes it.</summary>
    public IReadOnlyList<CertificateTemplate> SuccessorsOf(CertificateTemplate template) =>
        Superseded.FirstOrDefault(candidate => ReferenceEquals(candidate.Template, template))?.Successors ?? [];

    /// <summary>
    /// Every template the request passes down to from <paramref name="template"/>: its successors,
    /// theirs when they drop out in turn, and so on, each once, nearest first. Holds
    /// <paramref name="template"/> itself when the chain leads back to it.
    /// </summary>
    public IReadOnlyList<CertificateTemplate> ChainOf(CertificateTemplate template)
    {
        List<CertificateTemplate> chain = [];
        Queue<CertificateTemplate> next = new(SuccessorsOf(template));

        while (next.TryDequeue(out CertificateTemplate? successor))
        {
            if (chain.Exists(member => ReferenceEquals(member, successor)))
            {
                continue;
            }

            chain.Add(successor);

            foreach (CertificateTemplate onward in SuccessorsOf(successor))
            {
                next.Enqueue(onward);
            }
        }

        return chain;
    }
}

/// <summary>A candidate that candidates serving the request supersede.</summary>
/// <param name="Template">The Superseded Template.</param>
/// <param name="Successors">The candidates that name it and serve the request.</param>
public sealed record SupersededCandidate(CertificateTemplate Template, IReadOnlyList<CertificateTemplate> Successors);

/// <summary>How choosing a Certificate Template for a CSR went.</summary>
public enum CertificateTemplateSelectionOutcome
{
    /// <summary>Exactly one candidate accepts the CSR.</summary>
    Selected,

    /// <summary>No candidate accepts the CSR's key.</summary>
    KeyNotAccepted,

    /// <summary>No Certificate Template offers exactly the extended key usages the CSR asks for, or a fallback the tiers allow.</summary>
    NoMatchingTemplate,

    /// <summary>Several candidates accept the CSR.</summary>
    Ambiguous,
}
