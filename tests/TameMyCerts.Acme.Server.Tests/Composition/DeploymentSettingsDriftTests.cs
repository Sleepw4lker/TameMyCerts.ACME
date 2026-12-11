using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using TameMyCerts.Acme.Deployment;
using TameMyCerts.Acme.Domain.Configuration;
using TameMyCerts.Acme.Server.Composition;
using TameMyCerts.Acme.Server.Logging;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Composition;

/// <summary>
/// The files that spell the deployment's shared names in their own syntax, <c>appsettings.json</c>
/// and the installer's package, say what <see cref="DeploymentSettings"/> and the deployment tool's
/// constants say. A drift would fail silently: the two product directories above a default log
/// directory that is no longer recognised as the default are no longer hardened (ADR 0030), and an
/// option the tool does not know is refused only when an installation runs it.
/// </summary>
public sealed partial class DeploymentSettingsDriftTests
{
    private const string Package = "src/TameMyCerts.Acme.Installer/Package.wxs";

    private const string ShippedSettings = "src/TameMyCerts.Acme.Server/appsettings.json";

    private const string ProgramData = @"C:\ProgramData";

    /// <summary>The default log directory below the machine's program data, as Windows writes a path.</summary>
    private static readonly string s_defaultLogDirectory = string.Join(
        '\\',
        DeploymentSettings.ProductDirectoryName,
        DeploymentSettings.ServerDirectoryName,
        DeploymentSettings.LogDirectoryName);

    private static readonly string[] s_verbs =
    [
        DeploymentRunner.ProvisionDatabaseVerb,
        DeploymentRunner.GrantDataAccessVerb,
        DeploymentRunner.PrepareLogDirectoryVerb,
        DeploymentRunner.WithdrawDataAccessVerb,
        DeploymentRunner.WithdrawLogDirectoryAccessVerb,
        DeploymentRunner.WriteSettingsVerb,
    ];

    private static readonly string[] s_options =
    [
        DeploymentRunner.ConnectionStringOption,
        DeploymentRunner.AccountOption,
        DeploymentRunner.VirtualAccountOption,
        DeploymentRunner.PathOption,
        DeploymentRunner.SettingsOption,
        DeploymentRunner.BaseUrlOption,
        DeploymentRunner.LogDirectoryOption,
    ];

    /// <summary>A deployment tool command line in the package: the verb, then the rest of the line.</summary>
    [GeneratedRegex(@"TameMyCerts\.Acme\.Deployment\.exe"" (?<verb>\S+)(?<options>.*)$")]
    private static partial Regex DeploymentCommandLine();

    /// <summary>An option name on a command line.</summary>
    [GeneratedRegex(@"(?<=\s)--[a-z-]+")]
    private static partial Regex OptionName();

    [Fact]
    public void The_settings_keys_are_the_ones_the_ACME_Server_binds()
    {
        Assert.Equal($"{AcmeServerOptions.SectionName}:{nameof(AcmeServerOptions.BaseUrl)}", DeploymentSettings.BaseUrlKey);
        Assert.Equal(
            $"{AcmeServerOptions.SectionName}:{nameof(AcmeServerOptions.ConnectionString)}",
            DeploymentSettings.ConnectionStringKey);
        Assert.Equal(
            $"{DiagnosticLogOptions.SectionName}:{nameof(DiagnosticLogOptions.Directory)}",
            DeploymentSettings.DiagnosticLogDirectoryKey);
    }

    [Fact]
    public void The_ACME_Server_s_default_log_directory_is_the_one_the_deployment_tool_hardens_the_directories_above()
    {
        string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);

        IReadOnlyList<string> levels = DiagnosticLogDirectory.Levels(new DiagnosticLogOptions().Directory, programData);

        Assert.Equal(
            [
                Path.Combine(programData, DeploymentSettings.ProductDirectoryName),
                Path.Combine(programData, DeploymentSettings.ProductDirectoryName, DeploymentSettings.ServerDirectoryName),
                Path.Combine(
                    programData,
                    DeploymentSettings.ProductDirectoryName,
                    DeploymentSettings.ServerDirectoryName,
                    DeploymentSettings.LogDirectoryName),
            ],
            levels);
    }

    [Fact]
    public void The_shipped_settings_name_the_default_log_directory_under_its_key()
    {
        using var settings = JsonDocument.Parse(
            File.ReadAllText(Path.Combine(WorkingTree.Root, ShippedSettings)),
            new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });

        JsonElement value = settings.RootElement;

        foreach (string section in DeploymentSettings.DiagnosticLogDirectoryKey.Split(':'))
        {
            value = value.GetProperty(section);
        }

        Assert.Equal(@"%ProgramData%\" + s_defaultLogDirectory, value.GetString());
    }

    [Fact]
    public void The_package_defaults_the_log_directory_to_the_one_the_deployment_tool_hardens_the_directories_above()
    {
        string value = (string)PackageDocument().Descendants()
            .Single(element => element.Name.LocalName == "SetProperty"
                && (string?)element.Attribute("Action") == "SetLogDirectoryDefault")
            .Attribute("Value")!;

        string installed = value.Replace("[CommonAppDataFolder]", ProgramData + @"\", StringComparison.Ordinal);

        Assert.Equal("[CommonAppDataFolder]" + s_defaultLogDirectory, value);
        Assert.Equal(3, DiagnosticLogDirectory.Levels(installed, ProgramData).Count);
    }

    [Fact]
    public void The_package_runs_the_deployment_tool_with_only_its_verbs_and_options()
    {
        Match[] commandLines = [.. PackageDocument().Descendants()
            .SelectMany(element => element.Attributes())
            .Select(attribute => DeploymentCommandLine().Match(attribute.Value))
            .Where(match => match.Success)];

        Assert.NotEmpty(commandLines);
        Assert.All(commandLines, line => Assert.Contains(line.Groups["verb"].Value, s_verbs));
        Assert.All(
            commandLines.SelectMany(line => OptionName().Matches(line.Groups["options"].Value)),
            option => Assert.Contains(option.Value, s_options));
    }

    private static XDocument PackageDocument() => XDocument.Load(Path.Combine(WorkingTree.Root, Package));
}
