using System.Text.RegularExpressions;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Documentation;

/// <summary>
/// The glossary is a reference a reader looks terms up in, so it is in order, and every page writes
/// its terms the way it does; and no published page points at the internal findings.
/// </summary>
public sealed partial class DocumentationTests
{
    /// <summary>
    /// Wordings that point a reader at the internal record of how the clients and AD CS behave: "the
    /// findings", "our findings", "the findings page", <c>docs/findings</c>.
    /// </summary>
    [GeneratedRegex(@"\b(?:the|our|these|those|lab|technical|internal|recorded)\s+findings\b|\bfindings\s+(?:page|document|file|entry|entries|list)\b|docs/findings", RegexOptions.IgnoreCase)]
    private static partial Regex FindingsReference();

    [Fact]
    public void The_glossary_lists_its_terms_in_alphabetical_order()
    {
        WorkingTree.RequireGuideSources();

        string[] terms = GlossaryTerms();
        List<string> faults = [];

        for (int at = 1; at < terms.Length; at++)
        {
            if (string.Compare(terms[at - 1], terms[at], StringComparison.OrdinalIgnoreCase) > 0)
            {
                faults.Add($"{Glossary}:{LineOf(Glossary, terms[at])}: '{terms[at]}' comes after '{terms[at - 1]}'.");
            }
        }

        Assert.True(terms.Length >= 50, $"Only {terms.Length} glossary terms were found.");
        Assert.True(faults.Count == 0, string.Join('\n', faults) + "\nThe glossary's terms are in alphabetical order, case ignored.");
    }

    [Fact]
    public void Every_page_writes_each_multi_word_glossary_term_in_the_glossary_s_case()
    {
        WorkingTree.RequireGuideSources();

        string[] terms = [.. GlossaryTerms().Where(term => term.Contains(' '))];
        List<string> faults = [];

        foreach (string document in GuidePages())
        {
            string text = File.ReadAllText(document);

            // Code, italics and quotation marks hold somebody else's words (a command, a console's
            // label, a Windows message), not prose; they are blanked rather than removed so that a
            // position still names its line.
            string prose = Quoted().Replace(Italic().Replace(InlineCode().Replace(FencedCode().Replace(text, Blank), Blank), Blank), Blank);

            foreach (string term in terms)
            {
                Regex spelling = new($@"\b{string.Join(@"\s+", term.Split(' ').Select(Regex.Escape))}(?=s?\b)", RegexOptions.IgnoreCase);

                foreach (Match match in spelling.Matches(prose))
                {
                    string written = Whitespace().Replace(match.Value, " ");

                    if (!IsGlossaryCase(term, written) && !IsPartOfAName(prose, match) && !IsPlainPhrase(PluralOf(prose, match)))
                    {
                        faults.Add($"{Relative(document)}:{LineAt(text, match.Index)}: writes '{written}', which the glossary writes '{term}'.");
                    }
                }
            }
        }

        Assert.True(terms.Length >= 30, $"Only {terms.Length} multi-word glossary terms were found.");
        Assert.True(faults.Count == 0, $"{faults.Count} glossary terms are not written in the glossary's case:\n{string.Join('\n', faults)}");
    }

    [Fact]
    public void No_published_page_refers_to_the_findings()
    {
        WorkingTree.RequireGuideSources();

        List<string> faults = [];

        foreach (string document in PunctuationScope().Append(Path.Combine(WorkingTree.Root, "README.md")).Distinct())
        {
            string text = File.ReadAllText(document);

            faults.AddRange(FindingsReference().Matches(text)
                .Select(match => $"{Relative(document)}:{LineAt(text, match.Index)}: '{Whitespace().Replace(match.Value, " ")}'"));
        }

        Assert.True(faults.Count == 0, string.Join('\n', faults) + $"\n{TechnicalFindings} is internal: the published pages state the fact, " +
            "with a short reason where an administrator needs one, and never point at the findings.");
    }

    /// <summary>
    /// Phrases of plain English that share a glossary term's words, each written exactly so (its first
    /// letter in either case, for the start of a sentence), with why it is not the term. Any other
    /// spelling of the words is held to the glossary.
    /// </summary>
    private static readonly Dictionary<string, string> s_plainPhrases = new(StringComparer.Ordinal)
    {
        ["ACME server"] = "any server that speaks ACME, another one or a public one; the ACME Server is this product",
        ["ACME servers"] = "the plural of the same",
        ["request certificates"] = "the verb: the Enrollment Identity may request certificates",
        ["readiness reports"] = "the verb: readiness reports the channel degraded",
    };

    private static bool IsPlainPhrase(string written) =>
        s_plainPhrases.ContainsKey(written) || s_plainPhrases.ContainsKey(char.ToLowerInvariant(written[0]) + written[1..]);

    /// <summary>Text in italics, possibly wrapped: a console's label, a field, a section's name, or emphasis.</summary>
    [GeneratedRegex(@"(?<![*\w])\*(?![*\s])[^*]+?(?<![\s*])\*(?![*\w])")]
    private static partial Regex Italic();

    /// <summary>Text in double quotation marks, wrapped at most twice: a message quoted as Windows or a client writes it.</summary>
    [GeneratedRegex(@"""[^""\r\n]*(?:\r?\n[^""\r\n]*){0,2}""")]
    private static partial Regex Quoted();

    /// <summary>
    /// Whether a term is written in the glossary's case. The first letter may be lower case where the
    /// glossary writes the term in sentence case, every later word in lower case or an abbreviation
    /// ("Policy module" is "a policy module", "Directory URL" "the directory URL"); a term in title
    /// case keeps its capitals everywhere.
    /// </summary>
    private static bool IsGlossaryCase(string term, string written)
    {
        bool sentenceCase = term.Split(' ').Skip(1).All(word => char.IsLower(word[0]) || word.All(char.IsUpper));

        return string.Equals(written[1..], term[1..], StringComparison.Ordinal)
            && (written[0] == term[0] || (sentenceCase && char.ToUpperInvariant(written[0]) == char.ToUpperInvariant(term[0])));
    }

    /// <summary>
    /// Whether a capitalised match is part of a longer name in title case, such as "ACME Renewal
    /// Information" or "Certificate Template Information", which is that name and not the term.
    /// </summary>
    private static bool IsPartOfAName(string prose, Match match)
    {
        if (!char.IsUpper(match.Value[0]))
        {
            return false;
        }

        return CapitalisedWordBefore().IsMatch(prose[..match.Index]) || CapitalisedWordAfter().IsMatch(prose[(match.Index + match.Length)..]);
    }

    [GeneratedRegex(@"[A-Z][A-Za-z]* $")]
    private static partial Regex CapitalisedWordBefore();

    [GeneratedRegex(@"^s? [A-Z][a-z]")]
    private static partial Regex CapitalisedWordAfter();

    /// <summary>A match as written, with the plural ending it is followed by.</summary>
    private static string PluralOf(string prose, Match match) =>
        Whitespace().Replace(match.Value, " ") + (match.Index + match.Length < prose.Length && prose[match.Index + match.Length] == 's' ? "s" : string.Empty);

    /// <summary>A match replaced by as many spaces, its line breaks kept.</summary>
    private static string Blank(Match match) => Regex.Replace(match.Value, @"[^\r\n]", " ");
}
