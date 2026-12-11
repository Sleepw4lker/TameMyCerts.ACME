using System.Globalization;
using System.Reflection;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Server.Composition;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Documentation;

/// <summary>
/// The settings an administrator reads about are the settings the code binds: every option property,
/// with the default its class gives it, in the configuration reference and in the shipped
/// <c>appsettings.json</c>, and the settings the guide calls read once are the ones that are.
/// </summary>
public sealed partial class DocumentationTests
{
    private const string InstallationGuide = "docs/operations/installation.md";

    /// <summary>
    /// What <see cref="OptionDefaults()"/> gives a list setting: its default is the key's absence,
    /// which the code that reads it turns into the built-in default (ADR 0118).
    /// </summary>
    private const string NotSet = "*not set*";

    [Fact]
    public void Every_option_is_documented_in_the_configuration_reference_with_the_default_its_class_gives_it()
    {
        WorkingTree.RequireGuideSources();

        Dictionary<string, string> documented = DocumentedSettings();
        List<string> faults = [];

        foreach ((string key, string value) in OptionDefaults())
        {
            if (!documented.TryGetValue(key, out string? cell))
            {
                faults.Add($"{ConfigurationReference} has no row for '{key}' (default '{value}').");

                continue;
            }

            if (!IsDocumentedDefault(value, cell))
            {
                faults.Add($"{ConfigurationReference}:{LineOf(ConfigurationReference, $"| `{key}` |")}: '{key}' is documented with the " +
                    $"default '{cell}', but its options class defaults to '{value}'.");
            }
        }

        HashSet<string> keys = [.. OptionDefaults().Keys];

        faults.AddRange(documented.Keys
            .Where(key => !keys.Contains(key))
            .Select(key => $"{ConfigurationReference}:{LineOf(ConfigurationReference, $"| `{key}` |")}: documents '{key}', which no options class binds."));

        Assert.True(faults.Count == 0, string.Join('\n', faults) + "\nThe configuration reference has one row per setting, quoting the default as the shipped file spells it: " +
            "*required* or *none* for an empty one.");
    }

    [Fact]
    public void Every_option_is_in_the_shipped_settings_file_with_the_default_its_class_gives_it()
    {
        Dictionary<string, string> shipped = ShippedAcmeSettings();
        Dictionary<string, string> defaults = OptionDefaults();
        List<string> faults = [];

        foreach ((string key, string value) in defaults.Where(setting => setting.Value != NotSet))
        {
            if (!shipped.TryGetValue(key, out string? file))
            {
                faults.Add($"{ShippedSettings} does not list '{key}' (default '{value}').");
            }
            else if (!string.Equals(Environment.ExpandEnvironmentVariables(file), value, StringComparison.Ordinal))
            {
                faults.Add($"{ShippedSettings} sets '{key}' to '{file}', but its options class defaults to '{value}'.");
            }
        }

        faults.AddRange(shipped.Keys
            .Where(key => !defaults.ContainsKey(key))
            .Select(key => $"{ShippedSettings} sets '{key}', which no options class binds."));

        Assert.True(faults.Count == 0, string.Join('\n', faults) + "\nThe shipped file is the whole list of settings an administrator reads, " +
            "each with the default the code would use without it, but for the lists, which it leaves out.");
    }

    [Fact]
    public void The_shipped_settings_file_sets_no_list_setting_and_holds_no_array()
    {
        // ADR 0118: a list in the shipped file would be merged with the deployment's by index, so a
        // shorter list there would keep the shipped file's tail, and an empty one could not empty it.
        string[] lists = [.. OptionDefaults().Where(setting => setting.Value == NotSet).Select(setting => setting.Key)];
        JsonNode shipped = JsonNode.Parse(File.ReadAllText(Path.Combine(WorkingTree.Root, ShippedSettings)))!;

        Assert.Equal(9, lists.Length);
        Assert.Empty(ShippedAcmeSettings().Keys.Intersect(lists, StringComparer.OrdinalIgnoreCase));
        Assert.DoesNotContain(Descendants(shipped), node => node is JsonArray);

        static IEnumerable<JsonNode?> Descendants(JsonNode? node) =>
            node is JsonObject children
                ? children.SelectMany(child => Descendants(child.Value).Prepend(child.Value))
                : [];
    }

    /// <summary>
    /// A sentence of the guide that lists the settings read once, at startup: the backticked keys
    /// between "settings read once" (or the list's opening) and "read once" / "are not reloaded".
    /// </summary>
    [GeneratedRegex(@"(?:The settings read once, at startup \((?<list>[^)]*)\)|reload without a restart\.(?<list>.*?)\bread once, at startup)", RegexOptions.Singleline)]
    private static partial Regex StartupOnlyList();

    [Theory]
    [InlineData(ConfigurationReference)]
    [InlineData(InstallationGuide)]
    public void The_settings_the_guide_calls_read_once_are_those_no_reload_rebuilds(string page)
    {
        WorkingTree.RequireGuideSources();

        string text = File.ReadAllText(Path.Combine(WorkingTree.Root, page));
        Match list = StartupOnlyList().Match(text);

        Assert.True(list.Success, $"{page} no longer lists the settings read once, at startup, in a sentence this test finds.");

        Dictionary<string, string> defaults = OptionDefaults();

        // A section named on its own stands for every setting in it.
        HashSet<string> listed = [.. Backticked().Matches(list.Groups["list"].Value)
            .Select(match => match.Groups[1].Value)
            .SelectMany(name => defaults.Keys.Where(key => key == name || key.StartsWith(name + ":", StringComparison.Ordinal)))];

        HashSet<string> readOnce = StartupOnlySettings();
        string line = $"{page}:{LineAt(text, list.Index)}";

        Assert.True(
            listed.SetEquals(readOnce),
            $"{line}: the settings read once are listed as [{string.Join(", ", listed.Order(StringComparer.Ordinal))}], but those no reload " +
            $"rebuilds are [{string.Join(", ", readOnce.Order(StringComparer.Ordinal))}]. Missing: [{string.Join(", ", readOnce.Except(listed))}]; " +
            $"not read once: [{string.Join(", ", listed.Except(readOnce))}].");
    }

    /// <summary>
    /// The settings no reload rebuilds: those of every options class that the composition registers
    /// without a change-token source (<c>AddStartupOptions</c>), and those of a class it does not
    /// register as options at all, which its one reader binds once at startup (the Diagnostic Log's).
    /// </summary>
    private static HashSet<string> StartupOnlySettings()
    {
        ServiceCollection services = new();
        services.AddAcmeServer(new ConfigurationBuilder().Build());

        HashSet<Type> reloadable = [.. services
            .Select(descriptor => descriptor.ServiceType)
            .Where(type => type.IsGenericType && type.GetGenericTypeDefinition() == typeof(IOptionsChangeTokenSource<>))
            .Select(type => type.GetGenericArguments()[0])];

        return [.. OptionsTypes()
            .Where(type => !reloadable.Contains(type))
            .SelectMany(type => OptionDefaults(type).Keys)];
    }

    /// <summary>Every setting the options classes bind, with the default the class gives it, spelled as the shipped file spells it.</summary>
    private static Dictionary<string, string> OptionDefaults() =>
        OptionsTypes().SelectMany(type => OptionDefaults(type)).ToDictionary(StringComparer.Ordinal);

    private static Dictionary<string, string> OptionDefaults(Type type)
    {
        Dictionary<string, string> defaults = [];

        CollectDefaults(Activator.CreateInstance(type)!, SectionOf(type), defaults);

        return defaults;
    }

    private static void CollectDefaults(object options, string prefix, Dictionary<string, string> defaults)
    {
        foreach (PropertyInfo property in options.GetType().GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .Where(property => property.SetMethod?.IsPublic == true))
        {
            string key = $"{prefix}:{property.Name}";
            object? value = property.GetValue(options);

            if (property.PropertyType == typeof(string[]))
            {
                defaults[key] = NotSet;

                continue;
            }

            // A policy's own options class (a rate limit's permit limit and window) is a section of its own.
            if (property.PropertyType.IsClass && property.PropertyType != typeof(string))
            {
                CollectDefaults(value!, key, defaults);

                continue;
            }

            defaults[key] = value switch
            {
                bool flag => flag ? "true" : "false",
                TimeSpan span => span.ToString("c", CultureInfo.InvariantCulture),
                IFormattable number => number.ToString(null, CultureInfo.InvariantCulture),
                _ => (string)value!,
            };
        }
    }

    /// <summary>
    /// Every options class of an <c>Acme</c> section: the classes with a <c>SectionName</c> in the
    /// ACME Server's assembly and the assemblies of this product it references.
    /// </summary>
    private static IEnumerable<Type> OptionsTypes()
    {
        Assembly server = typeof(AcmeServerOptions).Assembly;

        return server.GetReferencedAssemblies()
            .Where(name => name.Name!.StartsWith("TameMyCerts.Acme.", StringComparison.Ordinal))
            .Select(Assembly.Load)
            .Append(server)
            .SelectMany(assembly => assembly.GetTypes())
            .Where(type => SectionOf(type).StartsWith("Acme", StringComparison.Ordinal));
    }

    private static string SectionOf(Type type) =>
        type.GetField("SectionName", BindingFlags.Public | BindingFlags.Static)?.GetRawConstantValue() as string ?? string.Empty;

    /// <summary>
    /// Whether a default cell of the configuration reference quotes the default: <c>*required*</c>
    /// or <c>*none*</c> for an empty one, <c>*not set*</c> for a list, otherwise the value in backticks, as the shipped file
    /// spells it (an environment variable in it stands for what it expands to).
    /// </summary>
    private static bool IsDocumentedDefault(string value, string cell)
    {
        if (value == NotSet)
        {
            return cell == NotSet;
        }

        if (value.Length == 0)
        {
            return cell is "*required*" or "*none*";
        }

        Match quoted = Backticked().Match(cell);

        return quoted.Success && quoted.Index == 0
            && string.Equals(Environment.ExpandEnvironmentVariables(quoted.Groups[1].Value), value, StringComparison.Ordinal);
    }

    /// <summary>The line, counted from 1, of the first line of a page that contains a text, or 0 when none does.</summary>
    private static int LineOf(string page, string text) =>
        Array.FindIndex(File.ReadAllLines(Path.Combine(WorkingTree.Root, page)), line => line.Contains(text, StringComparison.Ordinal)) + 1;

    /// <summary>The line, counted from 1, that a position of a text is on.</summary>
    private static int LineAt(string text, int index) => text.AsSpan(0, index).Count('\n') + 1;
}
