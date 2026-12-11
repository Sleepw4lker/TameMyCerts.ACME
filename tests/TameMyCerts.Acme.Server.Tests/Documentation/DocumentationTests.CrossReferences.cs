using System.Text.RegularExpressions;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Documentation;

/// <summary>
/// A reference the reader follows leads somewhere: a section named with its page is a heading of
/// that page, a section named below or above is a heading of the page it is on, and a setting the
/// guide names is one the ACME Server binds.
/// </summary>
public sealed partial class DocumentationTests
{
    /// <summary>A heading line: one to six hashes, a space, the heading.</summary>
    [GeneratedRegex(@"^#{1,6}[ \t]+(?<heading>.+?)[ \t]*\r?$", RegexOptions.Multiline)]
    private static partial Regex HeadingLine();

    /// <summary>
    /// A section of another page: <c>`page.md`, *Section*</c>, the section possibly wrapped. The page is
    /// a page of the guide by its name, or a README by its path from the repository root
    /// (<c>`docs/clients/README.md`, *Section*</c>), since a README has no name of its own.
    /// </summary>
    [GeneratedRegex(@"`(?:(?:docs/(?:operations|clients)/)?(?<page>[a-z0-9-]+\.md)|(?<readme>(?:[A-Za-z0-9._-]+/)+README\.md))`,\s+\*(?<section>[^*\s][^*]*?)\*")]
    private static partial Regex PageSectionReference();

    /// <summary>
    /// A section named before a page given by its path from the repository root:
    /// <c>*Section* in `docs/clients/README.md`</c>, possibly wrapped. Bold text is not a section.
    /// </summary>
    [GeneratedRegex(@"(?<![*\w])\*(?<section>[A-Z][^*]*?)\*\s+in\s+`(?<path>(?:[A-Za-z0-9._-]+/)+[A-Za-z0-9._-]+\.md)`")]
    private static partial Regex SectionInPathReference();

    /// <summary>
    /// A section in parentheses after a page given by its path from the repository root:
    /// <c>`docs/clients/README.md` (*Section*)</c>, possibly wrapped. The parentheses hold the section alone.
    /// </summary>
    [GeneratedRegex(@"`(?<path>(?:[A-Za-z0-9._-]+/)+[A-Za-z0-9._-]+\.md)`\s+\(\*(?<section>[^*\s][^*]*?)\*\)")]
    private static partial Regex PathSectionInParentheses();

    /// <summary>A backticked README: <c>`README.md`</c>, or a path ending in one.</summary>
    [GeneratedRegex(@"`(?<path>(?:[A-Za-z0-9._-]+/)*README\.md)`")]
    private static partial Regex ReadmeReference();

    /// <summary>A section of the same page, said to be below or above: <c>*Section* below</c>, <c>*Section*, above</c>.</summary>
    [GeneratedRegex(@"(?<![*`])\*(?<section>[A-Z][^*]*?)\*,?\s+(?<direction>below|above)\b")]
    private static partial Regex RelativeSectionReference();

    /// <summary>A section named without its page: <c>see *Section*</c>, <c>under *Section*</c>, <c>in *Section*</c>.</summary>
    [GeneratedRegex(@"\b(?:see|under|in)\s+\*(?<section>[A-Z][^*]*?)\*(?!,?\s+(?:below|above|in\s+`))")]
    private static partial Regex NamedSectionReference();

    /// <summary>
    /// Labels of a Windows console that the guide names in italics after "in" or "under", as it names
    /// a section: where to look on the screen, which no heading has to be.
    /// </summary>
    private static readonly HashSet<string> s_consoleLabels = ["Applications and Services Logs", "Subject Alternative Name"];

    /// <summary>A backticked <c>Acme:</c> setting or section.</summary>
    [GeneratedRegex(@"`(?<key>Acme(?::[A-Za-z]+)*)[`=]")]
    private static partial Regex AcmeSetting();

    [Fact]
    public void Every_section_named_with_its_page_is_a_heading_of_that_page()
    {
        WorkingTree.RequireGuideSources();

        List<string> faults = [];
        int references = 0;
        int intoReadme = 0;

        foreach (string document in GuidePages())
        {
            string text = File.ReadAllText(document);

            foreach (Match reference in PageSectionReference().Matches(text))
            {
                references++;
                intoReadme += reference.Groups["readme"].Success ? 1 : 0;

                string section = Whitespace().Replace(reference.Groups["section"].Value, " ");
                Group readme = reference.Groups["readme"];
                string? target = readme.Success ? RepositoryFile(readme.Value) : GuidePage(reference.Groups["page"].Value, document);

                if (target is null)
                {
                    faults.Add(readme.Success
                        ? $"{Relative(document)}:{LineAt(text, reference.Index)}: names a section of '{readme.Value}', which is no file at that path from the repository root."
                        : $"{Relative(document)}:{LineAt(text, reference.Index)}: names a section of '{reference.Groups["page"].Value}', which is no page of the User Guide.");
                }
                else if (!Headings(target).Any(heading => heading.Text == section))
                {
                    faults.Add($"{Relative(document)}:{LineAt(text, reference.Index)}: names the section *{section}* of {Relative(target)}, which has no such heading.");
                }
            }
        }

        Assert.True(references >= 30, $"Only {references} references to a section of another page were found.");
        Assert.True(intoReadme >= 3, $"Only {intoReadme} references to a section of a README were found.");
        Assert.True(faults.Count == 0, string.Join('\n', faults) + "\nA section is named by its heading exactly, so that a reader can search for it.");
    }

    [Theory]
    [InlineData("(`docs/clients/README.md`, *Installing the root into a Linux trust store*)", "docs/clients/README.md", "Installing the root into a Linux trust store")]
    [InlineData("`tests/Interoperability/README.md`,\n*How the suite runs*", "tests/Interoperability/README.md", "How the suite runs")]
    public void A_section_of_a_README_named_by_its_path_from_the_root_is_a_reference_to_check(string text, string readme, string section)
    {
        Match reference = PageSectionReference().Match(text);

        Assert.True(reference.Success, $"'{text}' is not taken for a reference to a section of another page.");
        Assert.Equal(readme, reference.Groups["readme"].Value);
        Assert.Equal(section, Whitespace().Replace(reference.Groups["section"].Value, " "));
    }

    [Fact]
    public void Every_section_named_in_or_beside_a_page_given_by_its_path_from_the_root_is_a_heading_of_that_page()
    {
        WorkingTree.RequireGuideSources();

        List<string> faults = [];
        int before = 0;
        int inParentheses = 0;

        foreach (string document in GuidePages())
        {
            string text = File.ReadAllText(document);

            foreach (Match reference in SectionInPathReference().Matches(text))
            {
                before++;
                faults.AddRange(PathSectionFaults(Relative(document), text, reference));
            }

            foreach (Match reference in PathSectionInParentheses().Matches(text))
            {
                inParentheses++;
                faults.AddRange(PathSectionFaults(Relative(document), text, reference));
            }
        }

        Assert.True(before >= 2, $"Only {before} references of the form *Section* in `path` were found.");
        Assert.True(inParentheses >= 2, $"Only {inParentheses} references of the form `path` (*Section*) were found.");
        Assert.True(faults.Count == 0, string.Join('\n', faults) + "\nA section is named by its heading exactly, so that a reader can search for it.");
    }

    [Theory]
    [InlineData("up. *How long each client waits* in `docs/clients/README.md` compares the clients.", "docs/clients/README.md", "How long each client waits")]
    [InlineData("*How long each\nclient waits* in\n`docs/clients/README.md`", "docs/clients/README.md", "How long each client waits")]
    [InlineData("*Health* in `docs/operations/configuration.md`", "docs/operations/configuration.md", "Health")]
    public void A_section_named_in_a_page_given_by_its_path_is_a_reference_to_check(string text, string path, string section)
    {
        Match reference = SectionInPathReference().Match(text);

        Assert.True(reference.Success, $"'{text}' is not taken for a reference to a section of a page.");
        Assert.Equal(path, reference.Groups["path"].Value);
        Assert.Equal(section, Whitespace().Replace(reference.Groups["section"].Value, " "));
    }

    [Theory]
    [InlineData("as `docs/clients/README.md` (*Installing the root into the Windows certificate\n  store*) shows", "docs/clients/README.md", "Installing the root into the Windows certificate store")]
    [InlineData("`docs/clients/README.md` (*Installing the root into a Linux trust store*)", "docs/clients/README.md", "Installing the root into a Linux trust store")]
    public void A_section_in_parentheses_after_a_page_given_by_its_path_is_a_reference_to_check(string text, string path, string section)
    {
        Match reference = PathSectionInParentheses().Match(text);

        Assert.True(reference.Success, $"'{text}' is not taken for a reference to a section of a page.");
        Assert.Equal(path, reference.Groups["path"].Value);
        Assert.Equal(section, Whitespace().Replace(reference.Groups["section"].Value, " "));
    }

    [Theory]
    [InlineData("**Important** in `docs/clients/README.md`")]
    [InlineData("*not* in `docs/clients/README.md`")]
    [InlineData("*How long each client waits* in `README.md`")]
    [InlineData("in *Health*, `docs/operations/configuration.md` (see *Health*)")]
    [InlineData("`docs/clients/README.md` (*Installing the root*, then *Renewal*)")]
    [InlineData("`docs/clients/README.md` (the *Renewal* section)")]
    public void Prose_around_a_page_given_by_its_path_is_not_taken_for_a_section_reference(string text)
    {
        Assert.False(SectionInPathReference().IsMatch(text), $"'{text}' is taken for *Section* in `path`.");
        Assert.False(PathSectionInParentheses().IsMatch(text), $"'{text}' is taken for `path` (*Section*).");
    }

    [Theory]
    [InlineData("*How long each client wait* in `docs/clients/README.md`", "docs/clients/caddy.md:1: names the section *How long each client wait* of docs/clients/README.md, which has no such heading.")]
    [InlineData("`docs/clients/README.md` (*Installing the root into the Windows store*)", "docs/clients/caddy.md:1: names the section *Installing the root into the Windows store* of docs/clients/README.md, which has no such heading.")]
    [InlineData("\n*Renewal* in `docs/clients/missing.md`", "docs/clients/caddy.md:2: names a section of 'docs/clients/missing.md', which is no file at that path from the repository root.")]
    public void A_section_named_with_a_page_given_by_its_path_that_is_no_heading_there_is_a_fault(string text, string fault)
    {
        WorkingTree.RequireGuideSources();

        Match reference = SectionInPathReference().Match(text) is { Success: true } before ? before : PathSectionInParentheses().Match(text);

        Assert.Equal(fault, Assert.Single(PathSectionFaults("docs/clients/caddy.md", text, reference)));
    }

    [Theory]
    [InlineData("*How long each client waits* in `docs/clients/README.md`")]
    [InlineData("`docs/clients/README.md` (*Installing the root into the Windows certificate store*)")]
    public void A_section_named_with_a_page_given_by_its_path_that_is_a_heading_there_is_no_fault(string text)
    {
        WorkingTree.RequireGuideSources();

        Match reference = SectionInPathReference().Match(text) is { Success: true } before ? before : PathSectionInParentheses().Match(text);

        Assert.Empty(PathSectionFaults("docs/clients/caddy.md", text, reference));
    }

    /// <summary>What is wrong with a reference to a section of a page given by its path from the repository root.</summary>
    private static IEnumerable<string> PathSectionFaults(string document, string text, Match reference)
    {
        string path = reference.Groups["path"].Value;
        string section = Whitespace().Replace(reference.Groups["section"].Value, " ");
        string? target = RepositoryFile(path);

        if (target is null)
        {
            yield return $"{document}:{LineAt(text, reference.Index)}: names a section of '{path}', which is no file at that path from the repository root.";
        }
        else if (!Headings(target).Any(heading => heading.Text == section))
        {
            yield return $"{document}:{LineAt(text, reference.Index)}: names the section *{section}* of {Relative(target)}, which has no such heading.";
        }
    }

    [Fact]
    public void A_section_of_a_page_named_by_its_name_is_not_taken_for_a_README()
    {
        Match reference = PageSectionReference().Match("`docs/operations/configuration.md`, *Health*");

        Assert.Equal("configuration.md", reference.Groups["page"].Value);
        Assert.False(reference.Groups["readme"].Success);
    }

    [Fact]
    public void No_page_the_manual_publishes_names_a_README_by_anything_but_its_path_from_the_root()
    {
        WorkingTree.RequireGuideSources();

        List<string> faults = [];
        int references = 0;

        foreach (string page in ManualPages())
        {
            string text = File.ReadAllText(page);

            references += ReadmeReference().Count(text);
            faults.AddRange(ReadmeFaults(Relative(page), text));
        }

        Assert.True(references >= 30, $"Only {references} READMEs named in the pages the manual publishes were found.");
        Assert.True(faults.Count == 0, string.Join('\n', faults));
    }

    [Theory]
    [InlineData("the onboarding chapter (`README.md`).", "README.md")]
    [InlineData("as `./README.md` says", "./README.md")]
    [InlineData("see\n`clients/README.md`", "clients/README.md")]
    public void A_README_named_by_a_bare_name_or_a_path_that_does_not_resolve_from_the_root_is_a_fault(string text, string named)
    {
        WorkingTree.RequireGuideSources();

        string fault = Assert.Single(ReadmeFaults("docs/clients/caddy.md", text));

        Assert.StartsWith($"docs/clients/caddy.md:{LineAt(text, text.IndexOf('`', StringComparison.Ordinal))}: names the README '{named}'", fault);
        Assert.Contains("`docs/clients/README.md`", fault, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("(`docs/clients/README.md`, *Installing the root into a Linux trust store*)")]
    [InlineData("the suite (`tests/Interoperability/README.md`)")]
    [InlineData("no README at all: `readme.txt`, `README` and `docs/clients/caddy.md`")]
    public void A_README_named_by_its_path_from_the_root_is_no_fault(string text)
    {
        WorkingTree.RequireGuideSources();

        Assert.Empty(ReadmeFaults("docs/clients/caddy.md", text));
    }

    /// <summary>
    /// Every README a page names other than by its path from the repository root, as
    /// <c>path:line: ...</c>. The manual turns <c>`docs/clients/README.md`</c> into a link to its chapter,
    /// but leaves a bare <c>`README.md`</c> as code (build/doc-templates/chapters.lua), and in the
    /// published guide a bare name or a path relative to the page could mean any README.
    /// </summary>
    private static List<string> ReadmeFaults(string path, string text) =>
        [.. ReadmeReference().Matches(text)
            .Where(reference => !reference.Groups["path"].Value.Contains('/', StringComparison.Ordinal)
                || reference.Groups["path"].Value.StartsWith("./", StringComparison.Ordinal)
                || RepositoryFile(reference.Groups["path"].Value) is null)
            .Select(reference => $"{path}:{LineAt(text, reference.Index)}: names the README '{reference.Groups["path"].Value}'. " +
                "Name a README by its path from the repository root, such as `docs/clients/README.md`: the published guide " +
                "links that to its chapter, and a bare name or a path from the page could mean any README.")];

    /// <summary>A file of this working tree by its path from the root, or null when there is none.</summary>
    private static string? RepositoryFile(string path)
    {
        string file = Path.Combine(WorkingTree.Root, path);

        return File.Exists(file) ? file : null;
    }

    [Fact]
    public void Every_section_said_to_be_below_or_above_is_a_heading_of_the_same_page_there()
    {
        WorkingTree.RequireGuideSources();

        List<string> faults = [];
        int references = 0;

        foreach (string document in GuidePages())
        {
            string text = File.ReadAllText(document);
            List<(string Text, int Line)> headings = Headings(document);

            foreach (Match reference in RelativeSectionReference().Matches(text))
            {
                references++;

                string section = Whitespace().Replace(reference.Groups["section"].Value, " ");
                int line = LineAt(text, reference.Index);
                bool below = reference.Groups["direction"].Value == "below";
                List<int> at = [.. headings.Where(heading => heading.Text == section).Select(heading => heading.Line)];

                if (at.Count == 0)
                {
                    faults.Add($"{Relative(document)}:{line}: names the section *{section}* {reference.Groups["direction"].Value}, but the page has no such heading.");
                }
                else if (!at.Any(heading => below ? heading > line : heading < line))
                {
                    faults.Add($"{Relative(document)}:{line}: says the section *{section}* is {reference.Groups["direction"].Value}, but its heading is on line {at[0]}.");
                }
            }
        }

        Assert.True(references >= 20, $"Only {references} references to a section below or above were found.");
        Assert.True(faults.Count == 0, string.Join('\n', faults));
    }

    [Fact]
    public void Every_section_named_without_its_page_is_a_heading_of_the_same_page_or_a_chapter()
    {
        WorkingTree.RequireGuideSources();

        HashSet<string> chapters = [.. GuidePages().Select(page => Headings(page).First().Text)];
        List<string> faults = [];
        int references = 0;

        foreach (string document in GuidePages())
        {
            string text = File.ReadAllText(document);
            HashSet<string> own = [.. Headings(document).Select(heading => heading.Text)];

            foreach (Match reference in NamedSectionReference().Matches(text))
            {
                // Preceded by its page, the reference is the other test's.
                if (text.AsSpan(0, reference.Index).TrimEnd().EndsWith(".md`,", StringComparison.Ordinal))
                {
                    continue;
                }

                references++;

                string section = Whitespace().Replace(reference.Groups["section"].Value, " ");

                // A menu path, or a label of a Windows console, is where to look on the screen, not a section.
                if (section.Contains(" > ", StringComparison.Ordinal) || s_consoleLabels.Contains(section))
                {
                    continue;
                }

                if (!own.Contains(section) && !chapters.Contains(section))
                {
                    faults.Add($"{Relative(document)}:{LineAt(text, reference.Index)}: names the section *{section}*, which is neither a heading " +
                        "of this page nor a chapter of the User Guide.");
                }
            }
        }

        Assert.True(references >= 10, $"Only {references} references to a section without its page were found.");
        Assert.True(faults.Count == 0, string.Join('\n', faults) + "\nA section of another page is named with its page: `page.md`, *Section*.");
    }

    [Fact]
    public void Every_setting_the_User_Guide_names_is_one_the_ACME_Server_binds()
    {
        WorkingTree.RequireGuideSources();

        string[] keys = [.. OptionDefaults().Keys];
        List<string> faults = [];
        int named = 0;

        foreach (string document in GuidePages().Append(Path.Combine(WorkingTree.Root, "CHANGELOG.md")))
        {
            string text = File.ReadAllText(document);

            foreach (Match setting in AcmeSetting().Matches(text))
            {
                named++;

                string key = setting.Groups["key"].Value;

                // A section stands for the settings in it.
                if (!keys.Any(known => known == key || known.StartsWith(key + ":", StringComparison.Ordinal)))
                {
                    faults.Add($"{Relative(document)}:{LineAt(text, setting.Index)}: names the setting '{key}', which no options class binds.");
                }
            }
        }

        Assert.True(named >= 50, $"Only {named} settings named in the User Guide were found.");
        Assert.True(faults.Count == 0, string.Join('\n', faults));
    }

    /// <summary>The headings of a page with their lines, counted from 1, leaving out fenced code, whose comments start with a hash too.</summary>
    private static List<(string Text, int Line)> Headings(string page)
    {
        string text = FencedCode().Replace(File.ReadAllText(page), block => new string('\n', block.Value.Count('\n')));

        return [.. HeadingLine().Matches(text).Select(match => (match.Groups["heading"].Value, LineAt(text, match.Index)))];
    }

    /// <summary>A page of the User Guide named by its file name: beside the page that names it, or in the other directory of the guide.</summary>
    private static string? GuidePage(string name, string from) =>
        new[] { Path.GetDirectoryName(from)!, Path.Combine(WorkingTree.Root, "docs/operations"), Path.Combine(WorkingTree.Root, ClientDirectory) }
            .Select(directory => Path.Combine(directory, name))
            .FirstOrDefault(File.Exists);
}
