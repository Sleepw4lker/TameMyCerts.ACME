using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Domain.Directory;

/// <summary>
/// Where every request that names no Profile lands, computed backwards from the Servable
/// Certificate Templates: complete and exact, so an administrator sees it before a client arrives.
/// </summary>
/// <remarks>
/// <para>
/// The enumeration. The key classes are every non-RSA algorithm or curve some template states, and
/// RSA split at each distinct minimum key size, since a template only tells RSA keys apart there:
/// [m1, m2), [m2, m3), up to [mk, infinity). The usage rows are always "none, or Server
/// Authentication" and "Server and Client Authentication" (the two default rows, never merged,
/// because the first tier of each differs), plus one row per distinct exact set of usages a template
/// offers that those do not cover, compared as sets. A sample key of each class is then put through
/// <see cref="CertificateTemplateSelection.Select(IReadOnlyList{CertificateTemplate}, KeyShape, IReadOnlySet{string}, bool)"/>,
/// the one place the rules live.
/// </para>
/// <para>
/// A request no listed row and column describes is refused whatever the templates are: an RSA key
/// below the smallest minimum, a curve no template states, a set of usages none offers. Those get
/// no row or column.
/// </para>
/// </remarks>
public sealed class TemplateSelectionTable
{
    private const string ServerAuthentication = ExtendedKeyUsageNames.ServerAuthentication;
    private const string ClientAuthentication = ExtendedKeyUsageNames.ClientAuthentication;

    private readonly IReadOnlyList<SupersededCell> _superseded;

    private TemplateSelectionTable(IReadOnlyList<TemplateSelectionEntry> entries, IReadOnlyList<SupersededCell> superseded)
    {
        Entries = entries;
        _superseded = superseded;
    }

    /// <summary>The table for no templates: nothing listed.</summary>
    public static TemplateSelectionTable Empty { get; } = new([], []);

    /// <summary>Every cell, row by row, the two default rows first.</summary>
    public IReadOnlyList<TemplateSelectionEntry> Entries { get; }

    /// <summary>Whether the table lists nothing, as when no template is Servable.</summary>
    public bool IsEmpty => Entries.Count is 0;

    /// <summary>The table for these Servable Certificate Templates.</summary>
    /// <param name="servable">The Servable templates.</param>
    /// <param name="names">The names the usages are shown under; the built-in ones when null.</param>
    public static TemplateSelectionTable Of(IReadOnlyList<CertificateTemplate> servable, ExtendedKeyUsageNames? names = null)
    {
        names ??= ExtendedKeyUsageNames.BuiltIn;

        if (servable.Count is 0)
        {
            return Empty;
        }

        List<KeyClass> keys = KeyClasses(servable);
        List<IReadOnlySet<string>> rows = UsageRows(servable);
        List<TemplateSelectionEntry> entries = [];
        List<SupersededCell> superseded = [];

        for (int row = 0; row < rows.Count; row++)
        {
            foreach (KeyClass key in keys)
            {
                CertificateTemplateSelectionResult result = CertificateTemplateSelection.Select(servable, key.Sample, rows[row]);

                TemplateSelectionEntry entry = new(
                    [.. rows[row].Order(StringComparer.Ordinal)],
                    key.Describe,
                    key.Phrase,
                    IsDefault: row < 2,
                    OutcomeOf(result),
                    result.Outcome switch
                    {
                        CertificateTemplateSelectionOutcome.Selected => [result.Template!.Name],
                        CertificateTemplateSelectionOutcome.Ambiguous => result.TiedTemplates,
                        _ => [],
                    },
                    result.Fallback,
                    names);

                entries.Add(entry);

                if (result.Outcome is CertificateTemplateSelectionOutcome.Selected)
                {
                    StillSelected(servable, result.Template!, result.Supersession, key.Sample, entry, superseded);
                }
            }
        }

        return new TemplateSelectionTable(entries, superseded);
    }

    /// <summary>
    /// The warnings the table gives: a tie in any cell, a Superseded Template still chosen because
    /// no successor accepts the key, none offers the usages the request is served by, or none
    /// would be chosen without it, and no default row selecting anything. Warnings only; they never
    /// change a health state.
    /// </summary>
    public IReadOnlyList<TemplateSelectionWarning> Warnings()
    {
        List<TemplateSelectionWarning> warnings = [];

        foreach (TemplateSelectionEntry entry in Entries.Where(entry => entry.Outcome is TemplateSelectionOutcome.Ambiguous))
        {
            string tied = string.Join(" and ", entry.CertificateTemplates.Select(name => $"'{name}'"));

            warnings.Add(new TemplateSelectionWarning(
                "TemplateSelectionAmbiguous",
                $"A client that names no profile and asks for {entry.UsageText} with {entry.KeyPhrase} is refused: {tied} tie. " +
                "Name one on the other's Superseded Templates tab, or change the usages or the key of one of them."));
        }

        foreach (IGrouping<(string Template, StillSelectedReason Reason, string Instead), SupersededCell> template in _superseded
            .GroupBy(cell => (cell.CertificateTemplate, cell.Reason, string.Join("|", cell.Instead))))
        {
            // Stryker disable once Linq: a group is never empty, so First and FirstOrDefault take the same cell
            SupersededCell first = template.First();
            string keys = string.Join(" or ", template.Select(cell => cell.Entry.KeyPhrase).Distinct(StringComparer.Ordinal));
            string rows = string.Join("; ", template.Select(cell => cell.Entry.UsageText).Distinct(StringComparer.Ordinal));
            string[] successors = [.. template.SelectMany(cell => cell.Successors).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)];
            string named = Quoted(successors);
            string its = successors.Length is 1 ? $"its successor {named}" : $"its successors {named}";
            string does = successors.Length is 1 ? "does" : "do";
            string lead = $"Superseded Template '{template.Key.Template}' is still chosen for a client that names no profile and sends {keys} " +
                $"(rows: {rows}), because ";

            warnings.Add(new TemplateSelectionWarning(
                "SupersededTemplateStillSelected",
                template.Key.Reason switch
                {
                    StillSelectedReason.KeyNotAccepted =>
                        $"{lead}{its} {does} not accept those keys. Such a client stays on it. " +
                        "Have it generate a key a successor accepts before you withdraw the Superseded Template.",
                    StillSelectedReason.UsagesNotOffered =>
                        $"{lead}{its} {does} not offer the extended key usages those rows are " +
                        "served by. Such a client stays on it. Have it ask for a successor's usages, or name the successor as its " +
                        "profile, before you withdraw the Superseded Template.",
                    _ => $"{lead}{its} would not be chosen for them without it: {WouldBe(first.Instead)}, and a third template " +
                        $"never takes a Superseded Template's clients. Such a client stays on it. {Remedy(template.Key.Template, first.Thirds)} " +
                        "before you withdraw the Superseded Template.",
                }));
        }

        if (!Entries.Any(entry => entry.IsDefault && entry.Outcome is TemplateSelectionOutcome.Selected))
        {
            warnings.Add(new TemplateSelectionWarning(
                "NoDefaultSelection",
                "No Certificate Template is chosen for a request for Server Authentication, or for Server and Client " +
                "Authentication: every client that names no profile is refused."));
        }

        return warnings;
    }

    /// <summary>Every cell the template wins, default and special-purpose rows alike.</summary>
    public IReadOnlyList<TemplateSelectionEntry> ChosenFor(CertificateTemplate template) =>
    [
        .. Entries.Where(entry =>
            entry.Outcome is TemplateSelectionOutcome.Selected
            && string.Equals(entry.CertificateTemplates[0], template.Name, StringComparison.OrdinalIgnoreCase)),
    ];

    /// <summary>
    /// What differs between a table and this one, one line per cell whose outcome changed, appeared
    /// or went: the old and the new, for the Diagnostic Log.
    /// </summary>
    public IReadOnlyList<string> ChangesFrom(TemplateSelectionTable previous)
    {
        var before = previous.Entries.ToDictionary(Identity, StringComparer.Ordinal);
        var after = Entries.ToDictionary(Identity, StringComparer.Ordinal);
        List<string> changes = [];

        foreach (TemplateSelectionEntry entry in Entries)
        {
            before.TryGetValue(Identity(entry), out TemplateSelectionEntry? old);

            if (old is null || !old.SameOutcomeAs(entry))
            {
                changes.Add($"{entry.UsageText} with {entry.KeyPhrase}: {old?.OutcomeText ?? "not listed"} -> {entry.OutcomeText}");
            }
        }

        changes.AddRange(previous.Entries
            .Where(entry => !after.ContainsKey(Identity(entry)))
            .Select(gone => $"{gone.UsageText} with {gone.KeyPhrase}: {gone.OutcomeText} -> not listed"));

        return changes;
    }

    /// <summary>
    /// Notes a cell won by a Superseded Template, as the selection decided it (ADR 0062): none of
    /// its successors serves the request, because none accepts the key, or one does and none
    /// offers the usages the request is served by; or one does, and the selection kept the
    /// Superseded Template because without it the request would have landed outside its chain of
    /// successors, on a third template, a tie or a refusal. A Superseded Template kept because
    /// templates name each other, its chain leading back to it or into such templates with nothing
    /// left that serves the request, is no request a migration left behind and is not noted: the
    /// Diagnostic Log warns of those templates.
    /// </summary>
    private static void StillSelected(
        IReadOnlyList<CertificateTemplate> servable,
        CertificateTemplate chosen,
        Supersession supersession,
        KeyShape key,
        TemplateSelectionEntry entry,
        List<SupersededCell> superseded)
    {
        List<CertificateTemplate> successors = [.. servable.Where(other => other.Supersedes(chosen.Oid))];

        if (successors.Count is 0)
        {
            return;
        }

        IReadOnlyList<CertificateTemplate> serving = supersession.SuccessorsOf(chosen);

        if (serving.Count is 0)
        {
            bool keyNotAccepted = !successors.Exists(successor => successor.Key.Accepts(key));

            superseded.Add(new SupersededCell(
                chosen.Name,
                entry,
                [.. successors.Select(successor => successor.Name)],
                keyNotAccepted ? StillSelectedReason.KeyNotAccepted : StillSelectedReason.UsagesNotOffered,
                Instead: [],
                Thirds: []));

            // Stryker disable once Statement: with no successor serving the request the selection never kept the Superseded Templates, so Instead is empty and the check below returns as well
            return;
        }

        IReadOnlyList<CertificateTemplate> chain = supersession.ChainOf(chosen);

        if (supersession.Instead.Count is 0 || chain.Any(member => ReferenceEquals(member, chosen)))
        {
            return;
        }

        superseded.Add(new SupersededCell(
            chosen.Name,
            entry,
            [.. serving.Select(successor => successor.Name)],
            StillSelectedReason.SuccessorWouldNotWin,
            supersession.Instead,
            [.. supersession.Instead.Where(name => !chain.Any(member => string.Equals(member.Name, name, StringComparison.Ordinal)))]));
    }

    /// <summary>What the request would have landed on without the Superseded Template: one template, or a tie.</summary>
    private static string WouldBe(IReadOnlyList<string> instead) =>
        instead.Count is 1 ? $"'{instead[0]}' would be chosen instead" : $"{Quoted(instead)} would tie";

    /// <summary>
    /// How to let the successor win: with a third template in the way, the successor offering
    /// what the Superseded Template offers, or the third template retired along with it; with
    /// only members of the chain tied, one of them naming the other.
    /// </summary>
    private static string Remedy(string predecessor, IReadOnlyList<string> thirds) =>
        thirds.Count is 0
            ? "Name one successor on the other's Superseded Templates tab"
            : $"Give the successor exactly the extended key usages of '{predecessor}', or name {Quoted(thirds)} on the " +
              $"successor's Superseded Templates tab too if {(thirds.Count is 1 ? "it is" : "they are")} being retired as well,";

    private static string Quoted(IEnumerable<string> names) => string.Join(" and ", names.Select(name => $"'{name}'"));

    private static string Identity(TemplateSelectionEntry entry) => $"{entry.UsageText}|{entry.Key}";

    private static TemplateSelectionOutcome OutcomeOf(CertificateTemplateSelectionResult result) => result.Outcome switch
    {
        CertificateTemplateSelectionOutcome.Selected => TemplateSelectionOutcome.Selected,
        CertificateTemplateSelectionOutcome.Ambiguous => TemplateSelectionOutcome.Ambiguous,
        _ => TemplateSelectionOutcome.NoMatch,
    };

    private static List<KeyClass> KeyClasses(IReadOnlyList<CertificateTemplate> servable)
    {
        List<KeyClass> classes = [];
        List<int> minima = [.. servable
            .Where(template => template.Key.Algorithm == KeyAlgorithm.Rsa)
            .Select(template => template.Key.MinimumRsaKeySize)
            .Distinct()
            .Order()];

        for (int index = 0; index < minima.Count; index++)
        {
            classes.Add(RsaKeyClass(minima[index], index == minima.Count - 1 ? null : minima[index + 1] - 1));
        }

        foreach (KeyAlgorithm algorithm in servable
            .Select(template => template.Key.Algorithm!.Value)
            .Where(algorithm => algorithm is not KeyAlgorithm.Rsa)
            .Distinct()
            .Order())
        {
            // Stryker disable once String: a key class's sample has an algorithm, so its algorithm OID is never read
            KeyShape sample = new(algorithm, string.Empty, RsaKeySize: 0);

            classes.Add(new KeyClass(KeyAlgorithms.Describe(algorithm), sample.Phrase(), sample));
        }

        return classes;
    }

    /// <summary>
    /// The class of RSA keys from <paramref name="minimum"/> bits up to <paramref name="maximum"/>,
    /// or without an upper bound for the largest minimum a template states.
    /// </summary>
    private static KeyClass RsaKeyClass(int minimum, int? maximum)
    {
        string bits = maximum is int upper ? $"{minimum} to {upper} bits" : $"at least {minimum} bits";

        return new KeyClass(
            $"RSA of {bits}",
            $"RSA keys of {bits}",
            // Stryker disable once String: a key class's sample has an algorithm, so its algorithm OID is never read
            new KeyShape(KeyAlgorithm.Rsa, string.Empty, minimum));
    }

    /// <summary>The two default rows, then every other exact set a template offers, each once whatever its order.</summary>
    private static List<IReadOnlySet<string>> UsageRows(IReadOnlyList<CertificateTemplate> servable)
    {
        List<IReadOnlySet<string>> rows =
        [
            new HashSet<string>(StringComparer.Ordinal),
            new HashSet<string>([ServerAuthentication, ClientAuthentication], StringComparer.Ordinal),
        ];

        // Offering exactly Server Authentication is what the first row asks for: covered.
        IReadOnlySet<string> serverOnly = new HashSet<string>([ServerAuthentication], StringComparer.Ordinal);

        foreach (CertificateTemplate template in servable
            .OrderBy(template => string.Join(' ', template.ExtendedKeyUsages.Order(StringComparer.Ordinal)), StringComparer.Ordinal))
        {
            if (!template.ExtendedKeyUsages.SetEquals(serverOnly) && !rows.Exists(row => row.SetEquals(template.ExtendedKeyUsages)))
            {
                rows.Add(template.ExtendedKeyUsages);
            }
        }

        return rows;
    }

    private sealed record KeyClass(string Describe, string Phrase, KeyShape Sample);

    /// <summary>
    /// A cell a Superseded Template wins, with its successors and why they do not take it: none
    /// accepts the key, none that does offers the usages the request is served by, or without it
    /// the request would land on what <paramref name="Instead"/> names, of which
    /// <paramref name="Thirds"/> are outside the successors' chain.
    /// </summary>
    private sealed record SupersededCell(
        string CertificateTemplate,
        TemplateSelectionEntry Entry,
        IReadOnlyList<string> Successors,
        StillSelectedReason Reason,
        IReadOnlyList<string> Instead,
        IReadOnlyList<string> Thirds);

    /// <summary>Why a Superseded Template is still chosen for a cell.</summary>
    private enum StillSelectedReason
    {
        KeyNotAccepted,
        UsagesNotOffered,
        SuccessorWouldNotWin,
    }
}

/// <summary>One cell of the <see cref="TemplateSelectionTable"/>: a request, and where it lands.</summary>
/// <param name="ExtendedKeyUsages">The usages the request asks for, sorted: empty for the first default row (none, or Server Authentication).</param>
/// <param name="Key">The class of keys, in the wording <see cref="TemplateKeyRequirement.Describe"/> uses.</param>
/// <param name="KeyPhrase">The key class as a sentence has it, for example "ECDSA P-256 keys".</param>
/// <param name="IsDefault">Whether the row is one of the two a client that asks for nothing special lands in.</param>
/// <param name="Outcome">What the selection decided.</param>
/// <param name="CertificateTemplates">The template chosen, or the ones that tie, by name.</param>
/// <param name="Fallback">Whether the second tier decided.</param>
/// <param name="Names">The names the row's usages are shown under.</param>
public sealed record TemplateSelectionEntry(
    IReadOnlyList<string> ExtendedKeyUsages,
    string Key,
    string KeyPhrase,
    bool IsDefault,
    TemplateSelectionOutcome Outcome,
    IReadOnlyList<string> CertificateTemplates,
    bool Fallback,
    ExtendedKeyUsageNames Names)
{
    /// <summary>The row's usages with the names they go by; none for the first default row, which asks for none.</summary>
    public IReadOnlyList<ExtendedKeyUsage> Usages => [.. ExtendedKeyUsages.Select(Names.Resolve)];

    /// <summary>The row's usages as a person reads them.</summary>
    public string UsageText => ExtendedKeyUsages.Count > 0
        ? string.Join(" + ", Usages.Select(usage => usage.Text))
        : "no usages or Server Authentication";

    /// <summary>The outcome as the Diagnostic Log words it: the template in quotes, a tie, or a refusal. The pages word it themselves, with links.</summary>
    public string OutcomeText => Outcome switch
    {
        TemplateSelectionOutcome.Selected => $"'{CertificateTemplates[0]}'{(Fallback ? " (fallback)" : string.Empty)}",
        TemplateSelectionOutcome.Ambiguous => $"refused: ambiguous ({string.Join(" = ", CertificateTemplates)})",
        _ => "refused",
    };

    /// <summary>Whether this cell lands where the other does.</summary>
    public bool SameOutcomeAs(TemplateSelectionEntry other) =>
        Outcome == other.Outcome && Fallback == other.Fallback && CertificateTemplates.SequenceEqual(other.CertificateTemplates);
}

/// <summary>What the selection decided for a cell.</summary>
public enum TemplateSelectionOutcome
{
    /// <summary>One template is chosen.</summary>
    Selected,

    /// <summary>Several tie, so the request is refused.</summary>
    Ambiguous,

    /// <summary>No template takes the request.</summary>
    NoMatch,
}

/// <summary>A warning on the table, in the shape the Certification Authorities' warnings have.</summary>
/// <param name="Warning">The stable name.</param>
/// <param name="Detail">What it means and what to change.</param>
public sealed record TemplateSelectionWarning(string Warning, string Detail);
