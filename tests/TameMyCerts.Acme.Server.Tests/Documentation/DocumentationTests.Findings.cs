using System.Text.RegularExpressions;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Documentation;

/// <summary>
/// The technical findings are an index (<c>docs/findings/technical-findings.md</c>) and a file per subject
/// and per client. A client's entries are held to the version the interoperability tier pins, a link in them
/// leads to a file, and a fact named with its file and heading is a heading of that file.
/// </summary>
public sealed partial class DocumentationTests
{
    private const string FindingsDirectory = "docs/findings";

    private const string ClientFindingsDirectory = "docs/findings/clients";

    /// <summary>A "Version checked" paragraph: the bold lead to the next blank line.</summary>
    [GeneratedRegex(@"^\*\*Version checked\.\*\*(?<text>.*?)(?=\r?\n\s*\r?\n|\z)", RegexOptions.Multiline | RegexOptions.Singleline)]
    private static partial Regex VersionChecked();

    /// <summary>A relative Markdown link: <c>[text](path)</c> or <c>[text](path#anchor)</c>, not a URL.</summary>
    [GeneratedRegex(@"\]\((?!https?:|mailto:|#)(?<target>[^)\s#]+)(?:#[^)\s]*)?\)")]
    private static partial Regex RelativeLink();

    /// <summary>
    /// A fact of the findings named with its file and heading: <c>docs/findings/ad-cs.md, "Heading"</c>,
    /// the path possibly backticked, the heading possibly wrapped onto a comment line of a script.
    /// </summary>
    [GeneratedRegex(@"(?<path>docs/findings/[a-z0-9/-]+\.md)`?,\s+""(?<section>[^""]+)""")]
    private static partial Regex FindingsSectionReference();

    /// <summary>
    /// A fact of the findings named from another findings file with a relative link and its heading:
    /// <c>[ad-cs.md](../ad-cs.md), "Heading"</c>, the heading possibly wrapped onto the next line.
    /// </summary>
    [GeneratedRegex(@"\]\((?!https?:|mailto:|#)(?<target>[^)\s#]+\.md)\),\s+""(?<section>[^""]+)""")]
    private static partial Regex FindingsSectionLink();

    /// <summary>A line break inside a reference, with the comment marker of a script's next line.</summary>
    [GeneratedRegex(@"\s*\r?\n\s*#?\s*")]
    private static partial Regex WrappedLine();

    [Fact]
    public void Every_Version_checked_line_of_a_clients_findings_names_the_version_the_interoperability_tier_pins()
    {
        WorkingTree.RequireGuideSources();

        Dictionary<string, string> pins = PinnedClients();
        List<string> faults = [];
        int lines = 0;

        foreach (string client in pins.Keys)
        {
            string file = $"{ClientFindingsDirectory}/{Path.GetFileName(ClientPage(client))}";
            string path = Path.Combine(WorkingTree.Root, file);

            if (!File.Exists(path))
            {
                faults.Add($"{InteroperabilityPins} pins {client}, but {file} does not exist.");

                continue;
            }

            string text = File.ReadAllText(path);
            Regex pinned = new($@"(?<![\d.]){Regex.Escape(pins[client])}(?!\.?\d)");
            List<(string Text, int Line)> headings = Headings(path);

            foreach (Match line in VersionChecked().Matches(text))
            {
                lines++;

                int at = LineAt(text, line.Index);
                string heading = headings.LastOrDefault(heading => heading.Line < at).Text;

                if (!pinned.IsMatch(line.Groups["text"].Value))
                {
                    faults.Add($"{file}:{at}: the entry '{heading}' was checked against '{Whitespace().Replace(line.Groups["text"].Value.Trim(), " ")}', " +
                        $"but {InteroperabilityPins} pins {client} {pins[client]}.");
                }
            }
        }

        // The entries that compare the clients name each client's version beside its name.
        string readme = Path.Combine(WorkingTree.Root, ClientFindingsDirectory, "README.md");
        string compared = File.ReadAllText(readme);

        foreach ((string client, string name) in ClientDisplayNames())
        {
            Regex version = new($@"(?<![\w-]){Regex.Escape(name)} v?(?<version>\d+\.\d+\.\d+)\b");

            foreach (Match line in VersionChecked().Matches(compared))
            {
                foreach (Match stated in version.Matches(line.Value))
                {
                    lines++;

                    if (stated.Groups["version"].Value != pins[client])
                    {
                        faults.Add($"{Relative(readme)}:{LineAt(compared, line.Index + stated.Index)}: states {stated.Value}, " +
                            $"but {InteroperabilityPins} pins {name} {pins[client]}.");
                    }
                }
            }
        }

        Assert.True(lines >= 70, $"Only {lines} client versions were found in the 'Version checked' lines of the findings.");
        Assert.True(faults.Count == 0, string.Join('\n', faults) + "\nRaising a pin means checking that client's entries against the new version, " +
            $"then changing their lines ({TechnicalFindings}).");
    }

    [Fact]
    public void Every_relative_link_in_the_findings_leads_to_a_file()
    {
        WorkingTree.RequireGuideSources();

        List<string> faults = [];
        int links = 0;

        foreach (string document in Directory.EnumerateFiles(Path.Combine(WorkingTree.Root, FindingsDirectory), "*.md", SearchOption.AllDirectories))
        {
            string text = File.ReadAllText(document);

            foreach (Match link in RelativeLink().Matches(text))
            {
                links++;

                if (!File.Exists(Path.GetFullPath(Path.Combine(Path.GetDirectoryName(document)!, link.Groups["target"].Value))))
                {
                    faults.Add($"{Relative(document)}:{LineAt(text, link.Index)}: links to '{link.Groups["target"].Value}', which is no file from there.");
                }
            }
        }

        Assert.True(links >= 25, $"Only {links} relative links were found in the findings.");
        Assert.True(faults.Count == 0, string.Join('\n', faults));
    }

    [Fact]
    public void Every_fact_of_the_findings_named_with_its_file_and_heading_is_a_heading_of_that_file()
    {
        WorkingTree.RequireGuideSources();

        string[] scripts = [.. Directory.EnumerateFiles(Path.Combine(WorkingTree.Root, "tests"), "*.ps*1", SearchOption.AllDirectories)
            .Where(script => script.EndsWith(".ps1", StringComparison.OrdinalIgnoreCase) || script.EndsWith(".psm1", StringComparison.OrdinalIgnoreCase))];
        List<string> faults = [];
        int references = 0;

        foreach (string document in Documents().Concat(scripts))
        {
            string text = File.ReadAllText(document);

            foreach (Match reference in FindingsSectionReference().Matches(text))
            {
                references++;

                string file = Path.Combine(WorkingTree.Root, reference.Groups["path"].Value);
                string section = WrappedLine().Replace(reference.Groups["section"].Value, " ");

                if (!File.Exists(file))
                {
                    faults.Add($"{Relative(document)}:{LineAt(text, reference.Index)}: names '{reference.Groups["path"].Value}', which does not exist.");
                }
                else if (!Headings(file).Any(heading => heading.Text == section))
                {
                    faults.Add($"{Relative(document)}:{LineAt(text, reference.Index)}: names the entry \"{section}\" of {reference.Groups["path"].Value}, which has no such heading.");
                }
            }
        }

        foreach (string document in Directory.EnumerateFiles(Path.Combine(WorkingTree.Root, FindingsDirectory), "*.md", SearchOption.AllDirectories))
        {
            string text = File.ReadAllText(document);

            foreach (Match reference in FindingsSectionLink().Matches(text))
            {
                references++;

                string file = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(document)!, reference.Groups["target"].Value));
                string section = WrappedLine().Replace(reference.Groups["section"].Value, " ");

                if (File.Exists(file) && !Headings(file).Any(heading => heading.Text == section))
                {
                    faults.Add($"{Relative(document)}:{LineAt(text, reference.Index)}: names the entry \"{section}\" of {Relative(file)}, which has no such heading.");
                }
            }
        }

        Assert.True(references >= 15, $"Only {references} references to an entry of the findings were found.");
        Assert.True(faults.Count == 0, string.Join('\n', faults) + "\nAn entry is named by its file and its heading exactly, so that a reader can find it.");
    }
}
