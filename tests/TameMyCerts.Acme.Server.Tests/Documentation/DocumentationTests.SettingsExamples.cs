using System.Text.RegularExpressions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Server.Composition;
using TameMyCerts.Acme.Server.Logging;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Documentation;

/// <summary>
/// Every settings file the User Guide shows is one the ACME Server reads as the guide says: a JSON
/// example an administrator copies starts, and one the guide marks as refused is refused (ADR 0118).
/// </summary>
public sealed partial class DocumentationTests
{
    private const string SettingsReference = "docs/operations/settings-reference.md";

    /// <summary>The comment that marks the example after it as one the ACME Server refuses.</summary>
    private const string RefusedMarker = "<!-- refused -->";

    /// <summary>What the installer writes, under every example: the two settings no start goes without.</summary>
    private static readonly Dictionary<string, string?> s_installerSettings = new()
    {
        ["Acme:BaseUrl"] = "https://acme.contoso.com",
        ["Acme:ConnectionString"] = "Server=sql01.contoso.com;Database=TameMyCertsAcme;Integrated Security=true;Encrypt=true",
    };

    /// <summary>A fenced <c>json</c> block, indented or not, with the line before it.</summary>
    [GeneratedRegex(@"(?<before>[^\n]*)\n(?<indent>[ ]*)```json\n(?<body>.*?)\n\k<indent>```", RegexOptions.Singleline)]
    private static partial Regex JsonBlock();

    /// <summary>A setting commented out in the settings reference: <c>// "Key": value</c>.</summary>
    [GeneratedRegex(@"^(\s*)// (?="")", RegexOptions.Multiline)]
    private static partial Regex CommentedSetting();

    [Fact]
    public void Every_JSON_example_of_the_User_Guide_is_a_whole_settings_file_the_ACME_Server_reads_as_the_guide_says()
    {
        WorkingTree.RequireGuideSources();

        List<string> faults = [];
        int examples = 0;
        int refused = 0;

        foreach (string page in GuidePages())
        {
            string text = File.ReadAllText(page).ReplaceLineEndings("\n");

            foreach (Match block in JsonBlock().Matches(text))
            {
                examples++;

                string indent = block.Groups["indent"].Value;
                string json = string.Join('\n', block.Groups["body"].Value.Split('\n').Select(line => line.StartsWith(indent, StringComparison.Ordinal) ? line[indent.Length..] : line));
                string where = $"{Relative(page)}:{LineAt(text, block.Groups["body"].Index)}";
                bool marked = block.Groups["before"].Value.Trim() == RefusedMarker;
                List<string> refusals = RefusalsOf(json);

                if (!json.StartsWith('{'))
                {
                    faults.Add($"{where}: is a fragment; an example is a whole file, starting with '{{'.");
                }
                else if (marked)
                {
                    refused++;

                    if (refusals.Count is 0)
                    {
                        faults.Add($"{where}: is marked as refused, but the ACME Server starts with it.");
                    }
                }
                else if (refusals.Count > 0)
                {
                    faults.Add($"{where}: the ACME Server refuses it: {string.Join(" ", refusals)}");
                }
            }
        }

        Assert.True(examples >= 20, $"Only {examples} JSON examples were found.");
        Assert.True(refused >= 1, "No example is marked as refused, so the check that one is refused checks nothing.");
        Assert.True(faults.Count == 0, string.Join('\n', faults));
    }

    [Fact]
    public void The_check_of_the_examples_refuses_what_the_ACME_Server_refuses()
    {
        Assert.Empty(RefusalsOf("{}"));
        Assert.Contains(
            "Acme:Validation:RetryDelays is a plain string, '00:00:05,00:00:15'; write it as a JSON array, as in \"RetryDelays\": [\"00:00:05\",\"00:00:15\"].",
            RefusalsOf("""{ "Acme": { "Validation": { "RetryDelays": "00:00:05,00:00:15" } } }"""));
        Assert.StartsWith(
            "Acme:DiagnosticLog:RetainedDays (0) must be between 1 and 3650",
            Assert.Single(RefusalsOf("""{ "Acme": { "DiagnosticLog": { "RetainedDays": 0 } } }""")),
            StringComparison.Ordinal);
        Assert.Single(RefusalsOf("""{ "Logging": { "LogLevel": { "Default": "Loud" } } }"""));
        Assert.Single(RefusalsOf("""{ "Acme": { "Validation": { "MaximumConcurrentAttempts": "many" } } }"""));
        Assert.Single(RefusalsOf("""{ "Acme": """));
    }

    [Fact]
    public void The_settings_reference_names_every_setting_and_shows_each_live_one_at_its_default()
    {
        WorkingTree.RequireGuideSources();

        string json = Assert.Single(JsonBlock().Matches(File.ReadAllText(Path.Combine(WorkingTree.Root, SettingsReference)).ReplaceLineEndings("\n"))).Groups["body"].Value;
        IConfigurationRoot live = Read(json);
        IConfigurationRoot every = Read(CommentedSetting().Replace(json, "$1"));
        Dictionary<string, string> defaults = OptionDefaults();
        List<string> faults = [];

        faults.AddRange(defaults.Keys
            .Where(key => !every.GetSection(key).Exists())
            .Select(key => $"{SettingsReference} does not name '{key}', live or commented out."));

        foreach ((string key, string? value) in live.GetSection("Acme").AsEnumerable(makePathsRelative: false).Where(setting => setting.Value is not null))
        {
            if (!defaults.TryGetValue(key, out string? expected) || expected == NotSet)
            {
                faults.Add($"{SettingsReference} sets '{key}', which is no setting with a value of its own by default.");
            }
            else if (!string.Equals(Environment.ExpandEnvironmentVariables(value!), expected, StringComparison.OrdinalIgnoreCase))
            {
                faults.Add($"{SettingsReference} sets '{key}' to '{value}', but its default is '{expected}'.");
            }
        }

        IConfigurationRoot shipped = new ConfigurationBuilder().AddJsonFile(Path.Combine(WorkingTree.Root, ShippedSettings)).Build();

        Assert.Equal(
            shipped.GetSection("Logging").AsEnumerable(makePathsRelative: true).OrderBy(setting => setting.Key, StringComparer.Ordinal),
            live.GetSection("Logging").AsEnumerable(makePathsRelative: true).OrderBy(setting => setting.Key, StringComparer.Ordinal));
        Assert.True(faults.Count == 0, string.Join('\n', faults));
    }

    /// <summary>Reads a settings file as the ACME Server reads <c>appsettings.Production.json</c>.</summary>
    private static IConfigurationRoot Read(string json)
    {
        using SettingsFileOnDisk file = new(json);

        return new ConfigurationBuilder().Add(file.Source(watched: false)).Build();
    }

    /// <summary>
    /// Why the ACME Server would refuse to start with <paramref name="json"/> as its
    /// <c>appsettings.Production.json</c>, over the shipped defaults and the settings the installer
    /// writes; empty when it would start. Every check of the start runs: the options of every
    /// section with their validators and the list form check, the logging levels and the Diagnostic
    /// Log's settings.
    /// </summary>
    private static List<string> RefusalsOf(string json)
    {
        IConfigurationRoot configuration;

        try
        {
            using SettingsFileOnDisk file = new(json);

            configuration = new ConfigurationBuilder()
                .AddJsonFile(Path.Combine(WorkingTree.Root, ShippedSettings))
                .AddInMemoryCollection(s_installerSettings)
                .Add(file.Source(watched: false))
                .Build();
        }
        catch (InvalidDataException unreadable)
        {
            return [unreadable.GetBaseException().Message];
        }

        List<string> failures = [.. LogLevelSettings.Refused(configuration).Values];
        ServiceCollection services = new();
        services.AddAcmeServer(configuration);

        using (ServiceProvider provider = services.BuildServiceProvider())
        {
            try
            {
                provider.GetRequiredService<IStartupValidator>().Validate();
            }
            catch (OptionsValidationException refused)
            {
                failures.AddRange(refused.Failures);
            }
            catch (AggregateException refused)
            {
                failures.AddRange(refused.InnerExceptions.OfType<OptionsValidationException>().SelectMany(exception => exception.Failures));
            }
            catch (InvalidOperationException unconvertible)
            {
                failures.Add(unconvertible.Message);
            }
        }

        DiagnosticLogOptions log = new();
        configuration.GetSection(DiagnosticLogOptions.SectionName).Bind(log);
        log.Directory = Environment.ExpandEnvironmentVariables(log.Directory);
        failures.AddRange(new DiagnosticLogOptionsValidator().Validate(null, log).Failures ?? []);

        return failures;
    }
}
