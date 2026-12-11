using System.Text.RegularExpressions;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Documentation;

/// <summary>
/// The ADRs are held to the shape they are frozen in at the first release: a heading, a status line,
/// a file name that carries a number of its own, and citations that lead somewhere.
/// </summary>
/// <remarks>
/// <para>
/// From the first release on an ADR is never rewritten: a changed decision gets a new ADR, and the old
/// one's status line is the only thing that changes, to <c>Superseded by ADR NNNN</c> or
/// <c>Accepted, amended by ADR NNNN</c>. So the status line is what a reader trusts, and a citation of
/// a number that does not exist (a retired one, or a typo) sends them nowhere.
/// </para>
/// <para>
/// The order these tests were written in: they failed on the tree before the pass of issue #881
/// finished, where eighteen ADRs had no status line, and they pass after it. Whether an ADR keeps
/// one line per paragraph is not checked: tables, lists and code blocks make a mechanical check noisy.
/// </para>
/// </remarks>
public sealed partial class AdrTests
{
    private const string AdrDirectory = "docs/adr";

    /// <summary>
    /// The numbers of removed ADRs. They are retired, never reused, and nothing may cite them; the
    /// citation check finds a citation of one because no file carries it. 0098 to 0111 amended
    /// earlier ADRs before the first release and were folded back into them (issue #995).
    /// </summary>
    private static readonly string[] s_retiredNumbers =
        ["0002", "0020", "0024", "0043", "0051", "0058", "0092", "0098", "0099",
         "0100", "0101", "0102", "0103", "0104", "0105", "0106", "0107", "0108", "0109", "0110", "0111"];

    /// <summary>The directories and root files whose text may cite an ADR.</summary>
    private static readonly string[] s_citingDirectories = ["docs", "src", "tests", "build"];

    private static readonly string[] s_citingRootFiles = ["AGENTS.md", "CHANGELOG.md", "README.md", "CONTEXT.md"];

    /// <summary>
    /// What is read for citations: text the repository writes itself. The documentation templates are
    /// another repository, a submodule, whose ADR numbers are its own.
    /// </summary>
    private static readonly string[] s_textExtensions =
        [".md", ".cs", ".csproj", ".props", ".targets", ".ps1", ".psm1", ".psd1", ".json", ".yml", ".yaml",
         ".sh", ".mjs", ".js", ".lua", ".xml", ".wxs", ".wxl", ".man", ".rc", ".cmd", ".txt"];

    private static readonly string[] s_skippedDirectories = ["bin", "obj", "node_modules", "TestResults", "doc-templates"];

    /// <summary>The file name of an ADR: four digits, a dash, the title in kebab case.</summary>
    [GeneratedRegex(@"^(\d{4})-[a-z0-9]+(?:-[a-z0-9]+)*\.md$")]
    private static partial Regex AdrFileName();

    /// <summary>The status line, in exactly one of its three forms.</summary>
    [GeneratedRegex(@"^Status: (?:Accepted|Superseded by ADR (?<n>\d{4})|Accepted, amended by ADR (?<n>\d{4})(?:, (?<n>\d{4}))*)$")]
    private static partial Regex StatusLine();

    /// <summary>
    /// A citation: <c>ADR NNNN</c> or <c>ADR-NNNN</c>, also when a comment wraps between the two. The
    /// text before it is captured to tell another repository's ADR from this one's.
    /// </summary>
    [GeneratedRegex(@"\bADR(?:[ -]|[ \t]*\r?\n[ \t/#*]*)(?<n>\d{4})\b")]
    private static partial Regex Citation();

    /// <summary>
    /// Another repository named right before a citation, which makes it that repository's ADR:
    /// the organisation's repository template, the sibling projects mRemoteUG and TameMyCerts (the
    /// policy module), and the documentation templates and lab repositories.
    /// </summary>
    [GeneratedRegex(@"\b(?:Repository-Template|mRemoteUG|TameMyCerts(?:\.DocTemplates|-Pester-Tests)?)\s+$")]
    private static partial Regex OtherRepository();

    [Fact]
    public void Every_ADR_has_a_heading_and_then_a_status_line_naming_only_ADRs_that_exist()
    {
        HashSet<string> numbers = AdrNumbers();
        List<string> faults = [];

        foreach (string file in AdrFiles())
        {
            string name = Path.GetFileName(file);
            string[] lines = File.ReadAllLines(file);

            if (lines.Length == 0 || !lines[0].StartsWith("# ", StringComparison.Ordinal) || lines[0].Length == 2)
            {
                faults.Add($"{name}: the first line is not '# ' and a heading");

                continue;
            }

            string? status = lines.Skip(1).FirstOrDefault(line => line.Trim().Length > 0);
            Match match = StatusLine().Match(status ?? string.Empty);

            if (!match.Success)
            {
                faults.Add($"{name}: the paragraph after the heading is '{status}', not 'Status: Accepted', " +
                    "'Status: Superseded by ADR NNNN' or 'Status: Accepted, amended by ADR NNNN[, NNNN]'");

                continue;
            }

            faults.AddRange(match.Groups["n"].Captures
                .Where(capture => !numbers.Contains(capture.Value))
                .Select(capture => $"{name}: its status names ADR {capture.Value}, which does not exist"));
        }

        Assert.True(faults.Count == 0, string.Join(Environment.NewLine, faults));
    }

    [Fact]
    public void Every_ADR_file_is_named_by_a_number_of_its_own_and_its_title_in_kebab_case()
    {
        List<string> faults = [];
        Dictionary<string, string> taken = [];

        foreach (string name in AdrFiles().Select(file => Path.GetFileName(file)))
        {
            Match match = AdrFileName().Match(name);

            if (!match.Success)
            {
                faults.Add($"{name}: not four digits, a dash and the title in kebab case");

                continue;
            }

            string number = match.Groups[1].Value;

            if (taken.TryGetValue(number, out string? other))
            {
                faults.Add($"{name}: ADR {number} is also {other}");
            }
            else if (s_retiredNumbers.Contains(number, StringComparer.Ordinal))
            {
                faults.Add($"{name}: ADR {number} is a retired number, which is never reused");
            }

            taken[number] = name;
        }

        Assert.True(faults.Count == 0, string.Join(Environment.NewLine, faults));
    }

    [Fact]
    public void Every_ADR_the_repository_cites_exists_unless_the_citation_names_another_repository()
    {
        HashSet<string> numbers = AdrNumbers();
        List<string> faults = [];
        int citations = 0;

        foreach (string file in CitingFiles())
        {
            string text = File.ReadAllText(file);

            foreach (Match match in Citation().Matches(text))
            {
                citations++;

                string number = match.Groups["n"].Value;
                string before = text[Math.Max(0, match.Index - 40)..match.Index];

                if (numbers.Contains(number) || OtherRepository().IsMatch(before))
                {
                    continue;
                }

                int line = text.AsSpan(0, match.Index).Count('\n') + 1;
                faults.Add($"{Relative(file)}:{line} cites ADR {number}, which docs/adr does not hold" +
                    (s_retiredNumbers.Contains(number, StringComparer.Ordinal) ? " (a retired number)" : string.Empty));
            }
        }

        Assert.True(citations > 100, $"Only {citations} ADR citations were found; the search has gone wrong.");
        Assert.True(faults.Count == 0,
            "A bare 'ADR NNNN' is an ADR of this repository; another repository's ADR is cited with that repository's name " +
            "before it (for example 'Repository-Template ADR 0004'):" + Environment.NewLine + string.Join(Environment.NewLine, faults));
    }

    /// <summary>The ADRs, which the published snapshot leaves out (ADR 0040); the tests skip there.</summary>
    private static string[] AdrFiles()
    {
        string directory = Path.Combine(WorkingTree.Root, AdrDirectory);

        Assert.SkipUnless(Directory.Exists(directory), "The ADRs are not part of this distribution (ADR 0040).");

        string[] files = Directory.GetFiles(directory, "*.md");

        Assert.NotEmpty(files);

        return files;
    }

    private static HashSet<string> AdrNumbers() =>
        [.. AdrFiles().Select(file => Path.GetFileName(file)[..4])];

    /// <summary>Every text file of the repository's own that may cite an ADR.</summary>
    private static IEnumerable<string> CitingFiles() =>
        s_citingDirectories
            .Select(directory => Path.Combine(WorkingTree.Root, directory))
            .Where(Directory.Exists)
            .SelectMany(TextFilesBelow)
            .Concat(s_citingRootFiles
                .Select(file => Path.Combine(WorkingTree.Root, file))
                .Where(File.Exists));

    private static IEnumerable<string> TextFilesBelow(string directory)
    {
        foreach (string file in Directory.EnumerateFiles(directory))
        {
            if (s_textExtensions.Contains(Path.GetExtension(file), StringComparer.OrdinalIgnoreCase))
            {
                yield return file;
            }
        }

        foreach (string child in Directory.EnumerateDirectories(directory))
        {
            if (s_skippedDirectories.Contains(Path.GetFileName(child), StringComparer.OrdinalIgnoreCase))
            {
                continue;
            }

            foreach (string file in TextFilesBelow(child))
            {
                yield return file;
            }
        }
    }

    private static string Relative(string path) => Path.GetRelativePath(WorkingTree.Root, path).Replace('\\', '/');
}
