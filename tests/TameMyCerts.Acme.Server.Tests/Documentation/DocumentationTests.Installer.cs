using System.Text.RegularExpressions;
using System.Xml.Linq;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Documentation;

/// <summary>
/// What the installation chapter says about the package is what the package does: the properties it
/// takes and their defaults, the ones it remembers, and the site and pool its example commands name.
/// </summary>
public sealed partial class DocumentationTests
{
    private const string Package = "src/TameMyCerts.Acme.Installer/Package.wxs";

    /// <summary>A row of the Properties table: a backticked property, then its default.</summary>
    [GeneratedRegex(@"^\|\s*`(?<property>[A-Z]+)`\s*\|\s*(?<default>[^|]*?)\s*\|", RegexOptions.Multiline)]
    private static partial Regex PropertyRow();

    /// <summary>An upper-case word: a property in a launch condition.</summary>
    [GeneratedRegex(@"\b[A-Z][A-Z_]+\b")]
    private static partial Regex UpperCaseWord();

    /// <summary>A property's name and nothing else: a registry key or a file name is not one.</summary>
    [GeneratedRegex(@"^[A-Z][A-Z_]+$")]
    private static partial Regex PropertyName();

    /// <summary>
    /// The ACME Server's site or application pool named in an example command: a WebAdministration
    /// or IISAdministration cmdlet's <c>-Name</c>, or the site an <c>appcmd set config</c> configures.
    /// </summary>
    [GeneratedRegex(@"-(?<kind>WebAppPool|WebBinding|Website|WebSite|IISSiteBinding)\b[^\r\n|]*?-Name '(?<name>[^']+)'|appcmd\.exe set config ""(?<name>[^""]+)""")]
    private static partial Regex IisNameInCommand();

    [Fact]
    public void The_Properties_table_lists_exactly_the_package_s_public_properties_with_their_defaults()
    {
        WorkingTree.RequireGuideSources();

        XDocument package = PackageDocument();
        string text = File.ReadAllText(Path.Combine(WorkingTree.Root, InstallationGuide));

        // The words a connection string leaves behind when msiexec cuts it at a space are declared
        // secure only so that the guard sees them; nobody is meant to give them.
        HashSet<string> guards = [.. package.Descendants().Where(element => element.Name.LocalName == "Launch"
                && ((string?)element.Attribute("Message") ?? string.Empty).Contains("cut short", StringComparison.Ordinal))
            .SelectMany(element => UpperCaseWord().Matches((string)element.Attribute("Condition")!).Select(match => match.Value))];

        string[] properties = [.. package.Descendants()
            .Where(element => element.Name.LocalName == "Property" && (string?)element.Attribute("Secure") == "yes")
            .Select(element => (string)element.Attribute("Id")!)
            .Where(property => !guards.Contains(property))];

        Dictionary<string, (string Default, int Line)> rows = PropertyRow().Matches(text)
            .ToDictionary(match => match.Groups["property"].Value, match => (match.Groups["default"].Value, LineAt(text, match.Index)));

        List<string> faults = [.. properties.Where(property => !rows.ContainsKey(property))
            .Select(property => $"{InstallationGuide}: the Properties table has no row for {property}, a public property of {Package}.")];
        faults.AddRange(rows.Keys.Except(properties)
            .Select(property => $"{InstallationGuide}:{rows[property].Line}: the Properties table lists {property}, which is no public property of {Package}."));

        foreach ((string property, string value) in PackageDefaults(package))
        {
            if (rows.TryGetValue(property, out (string Default, int Line) row) && row.Default != $"`{value}`")
            {
                faults.Add($"{InstallationGuide}:{row.Line}: gives {property} the default {row.Default}, but {Package} sets `{value}`.");
            }
        }

        Assert.NotEmpty(guards);
        Assert.True(faults.Count == 0, string.Join('\n', faults));
    }

    [Fact]
    public void The_properties_the_installation_chapter_says_are_remembered_are_those_the_package_writes_to_the_registry()
    {
        WorkingTree.RequireGuideSources();

        string text = File.ReadAllText(Path.Combine(WorkingTree.Root, InstallationGuide));
        int start = text.IndexOf("The installer remembers ", StringComparison.Ordinal);
        int end = text.IndexOf("None of it is secret.", start, StringComparison.Ordinal);

        Assert.True(start >= 0 && end > start, $"{InstallationGuide} no longer says which properties the installer remembers in a sentence this test finds.");

        HashSet<string> listed = [.. Backticked().Matches(text[start..end])
            .Select(match => match.Groups[1].Value)
            .Where(word => PropertyName().IsMatch(word))];
        HashSet<string> remembered = [.. PackageDocument().Descendants()
            .Where(element => element.Name.LocalName == "RegistryValue")
            .Select(element => (string)element.Attribute("Name")!)];

        Assert.True(
            listed.SetEquals(remembered),
            $"{InstallationGuide}:{LineAt(text, start)}: lists [{string.Join(", ", listed.Order(StringComparer.Ordinal))}] as remembered, but {Package} " +
            $"writes [{string.Join(", ", remembered.Order(StringComparer.Ordinal))}] to the registry.");
    }

    [Fact]
    public void Every_example_command_names_the_site_and_the_application_pool_the_package_creates_by_default()
    {
        WorkingTree.RequireGuideSources();

        Dictionary<string, string> defaults = PackageDefaults(PackageDocument());
        List<string> faults = [];
        int commands = 0;

        foreach (string document in GuidePages())
        {
            string text = File.ReadAllText(document);

            foreach (Match command in IisNameInCommand().Matches(text))
            {
                string name = command.Groups["name"].Value;

                // The site on the host being validated, which the reader is told to replace.
                if (name == "Default Web Site")
                {
                    continue;
                }

                commands++;

                string property = command.Groups["kind"].Value == "WebAppPool" ? "APPPOOLNAME" : "SITENAME";

                if (name != defaults[property])
                {
                    faults.Add($"{Relative(document)}:{LineAt(text, command.Index)}: names '{name}', but the package's default {property} is '{defaults[property]}'.");
                }
            }
        }

        Assert.True(commands >= 8, $"Only {commands} example commands naming the site or the pool were found.");
        Assert.True(faults.Count == 0, string.Join('\n', faults));
    }

    private static XDocument PackageDocument() => XDocument.Load(Path.Combine(WorkingTree.Root, Package));

    /// <summary>
    /// The defaults the package gives its properties: a property's own value, or the value of the
    /// action that sets its default, with the program data folder written as the guide writes it.
    /// </summary>
    private static Dictionary<string, string> PackageDefaults(XDocument package) =>
        package.Descendants()
            .Where(element => (element.Name.LocalName == "Property" && element.Attribute("Value") is not null && (string?)element.Attribute("Secure") == "yes")
                || (element.Name.LocalName == "SetProperty" && ((string?)element.Attribute("Action") ?? string.Empty).EndsWith("Default", StringComparison.Ordinal)))
            .ToDictionary(
                element => (string)element.Attribute("Id")!,
                element => ((string)element.Attribute("Value")!).Replace("[CommonAppDataFolder]", "%ProgramData%\\", StringComparison.Ordinal));
}
