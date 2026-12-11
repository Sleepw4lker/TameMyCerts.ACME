using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Documentation;

/// <summary>
/// The clients the interoperability tier drives are the clients the guide covers: each has its page,
/// verified against the version the tier pins, and a row in every table that compares the clients.
/// </summary>
public sealed partial class DocumentationTests
{
    private const string InteroperabilityPins = "tests/Interoperability/clients.json";

    /// <summary>The pages whose tables have a row per client.</summary>
    private static readonly string[] s_perClientTablePages =
        ["docs/operations/template-selection.md", "docs/clients/README.md", "docs/operations/security.md"];

    /// <summary>A client page's first claim: <c>Verified against **name version**</c>.</summary>
    [GeneratedRegex(@"^Verified against \*\*(?<name>.+?) (?<version>\d+(?:\.\d+)+)\*\*", RegexOptions.Multiline)]
    private static partial Regex VerifiedAgainst();

    [Fact]
    public void Every_client_the_interoperability_tier_pins_has_a_page_verified_against_that_version()
    {
        WorkingTree.RequireGuideSources();

        List<string> faults = [];

        foreach ((string client, string pin) in PinnedClients())
        {
            string page = ClientPage(client);
            string path = Path.Combine(WorkingTree.Root, page);

            if (!File.Exists(path))
            {
                faults.Add($"{InteroperabilityPins} pins {client}, but {page} does not exist.");

                continue;
            }

            Match verified = VerifiedAgainst().Match(File.ReadAllText(path));

            if (!verified.Success)
            {
                faults.Add($"{page}: has no 'Verified against **{client} <version>**' line.");
            }
            else if (verified.Groups["version"].Value != pin)
            {
                faults.Add($"{page}:{LineAt(File.ReadAllText(path), verified.Index)}: is verified against {verified.Groups["name"].Value} " +
                    $"{verified.Groups["version"].Value}, but {InteroperabilityPins} pins {pin}.");
            }
        }

        Assert.True(faults.Count == 0, string.Join('\n', faults) + "\nA client page states the version the interoperability tier proves.");
    }

    [Fact]
    public void Every_table_that_compares_the_clients_has_a_row_for_each_client()
    {
        WorkingTree.RequireGuideSources();

        Dictionary<string, string> names = ClientDisplayNames();
        List<string> faults = [];
        int tables = 0;

        foreach (string page in s_perClientTablePages)
        {
            string[] lines = File.ReadAllLines(Path.Combine(WorkingTree.Root, page));

            for (int header = 0; header < lines.Length; header++)
            {
                if (!lines[header].StartsWith("| Client |", StringComparison.Ordinal))
                {
                    continue;
                }

                tables++;

                string[] firstCells = [.. lines.Skip(header + 2).TakeWhile(line => line.StartsWith('|'))
                    .Select(line => line.Split('|')[1].Trim())];

                foreach (string name in names.Values)
                {
                    if (!firstCells.Any(cell => cell == name || cell.StartsWith(name + " ", StringComparison.Ordinal)))
                    {
                        faults.Add($"{page}:{header + 1}: the table '{lines[header].Trim()}' has no row for {name}.");
                    }
                }
            }
        }

        Assert.True(tables >= 8, $"Only {tables} tables with a Client column were found.");
        Assert.True(faults.Count == 0, string.Join('\n', faults) + "\nEvery client the interoperability tier drives has a row in every table that compares the clients.");
    }

    [Fact]
    public void Every_version_of_a_client_the_User_Guide_states_is_the_version_the_interoperability_tier_pins()
    {
        WorkingTree.RequireGuideSources();

        Dictionary<string, string> pins = PinnedClients();
        List<string> faults = [];
        int stated = 0;

        foreach ((string client, string name) in ClientDisplayNames())
        {
            // A three-part version beside the client's name is a version the guide was checked against;
            // "2.3.3 or later" names the release a feature arrived in.
            Regex version = new($@"(?<![\w-]){Regex.Escape(name)} v?(?<version>\d+\.\d+\.\d+)\b(?! or later)");

            foreach (string document in GuidePages())
            {
                string text = File.ReadAllText(document);

                foreach (Match match in version.Matches(text))
                {
                    stated++;

                    if (match.Groups["version"].Value != pins[client])
                    {
                        faults.Add($"{Relative(document)}:{LineAt(text, match.Index)}: states {match.Value}, but {InteroperabilityPins} pins {name} {pins[client]}.");
                    }
                }
            }
        }

        Assert.True(stated >= 20, $"Only {stated} client versions were found in the User Guide.");
        Assert.True(faults.Count == 0, string.Join('\n', faults));
    }

    /// <summary>
    /// Every client the interoperability tier pins, with its version. A client the host provides as a Debian
    /// package (mod_md, in <c>apache2-bin</c>) is pinned by the package's version, whose upstream part, without
    /// the epoch and the Debian revision, is the release its page is verified against.
    /// </summary>
    private static Dictionary<string, string> PinnedClients() =>
        JsonNode.Parse(
                File.ReadAllText(Path.Combine(WorkingTree.Root, InteroperabilityPins)),
                documentOptions: new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip })!["clients"]!
            .AsObject()
            .ToDictionary(client => client.Key, client => PinnedVersion(client.Value!.AsObject()), StringComparer.Ordinal);

    /// <summary>The version a pin stands for: a Debian package's upstream version, any other pin's version as it is.</summary>
    private static string PinnedVersion(JsonObject pin)
    {
        string version = pin["version"]!.GetValue<string>();

        if (!pin.ContainsKey("package"))
        {
            return version;
        }

        string upstream = version[(version.IndexOf(':', StringComparison.Ordinal) + 1)..];
        int revision = upstream.LastIndexOf('-');

        return revision > 0 ? upstream[..revision] : upstream;
    }

    /// <summary>Every pinned client with the name its page gives it (<c>Posh-ACME</c> for <c>posh-acme</c>).</summary>
    private static Dictionary<string, string> ClientDisplayNames() =>
        PinnedClients().Keys.ToDictionary(
            client => client,
            client => VerifiedAgainst().Match(File.ReadAllText(Path.Combine(WorkingTree.Root, ClientPage(client)))).Groups["name"].Value,
            StringComparer.Ordinal);

    /// <summary>
    /// A client's page: acme.sh is acme-sh.md, because a dot in a file name is an extension to too many tools, and
    /// mod_md is mod-md.md, as the other pages' names are written with dashes.
    /// </summary>
    private static string ClientPage(string client) => $"{ClientDirectory}/{client.Replace('.', '-').Replace('_', '-')}.md";
}
