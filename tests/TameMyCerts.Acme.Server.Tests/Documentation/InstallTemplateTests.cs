using System.IO.Enumeration;
using System.Text.RegularExpressions;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Documentation;

/// <summary>
/// <c>Install-AcmeServer.cmd</c> states the package's properties and its command line a second
/// time, where only a real run through it would notice a mistake, and neither CI nor the lab makes
/// one. So it is held to <c>Package.wxs</c> and to the User Guide's example here: a property the
/// package does not know would be set and silently do nothing.
/// </summary>
public sealed partial class InstallTemplateTests
{
    private const string Template = "src/TameMyCerts.Acme.Installer/Install-AcmeServer.cmd";
    private const string Package = "src/TameMyCerts.Acme.Installer/Package.wxs";
    private const string Guide = "docs/operations/installation.md";
    private const string Workflow = ".forgejo/workflows/build.yml";

    /// <summary>A <c>set</c> line of the template, in use or commented out. Its own variables are lower case.</summary>
    [GeneratedRegex(@"^(?:rem )?set ""([A-Z]+)=", RegexOptions.Multiline)]
    private static partial Regex SetLine();

    /// <summary>A property the template hands to msiexec, quoted right after the <c>=</c> and taken from its variable.</summary>
    [GeneratedRegex(@"([A-Z]+)=""%\1%""")]
    private static partial Regex PassedProperty();

    /// <summary>The template's msiexec call, its <c>^</c> line continuations included.</summary>
    [GeneratedRegex(@"^""%SystemRoot%\\System32\\msiexec\.exe"" (?:.*\^\r?\n)*.*$", RegexOptions.Multiline)]
    private static partial Regex TemplateCall();

    /// <summary>The first <c>msiexec /i</c> example of the guide.</summary>
    [GeneratedRegex(@"^msiexec /i .*$", RegexOptions.Multiline)]
    private static partial Regex GuideCall();

    /// <summary>A property on a command line, quoted or not.</summary>
    [GeneratedRegex(@"(?<=\s)([A-Z]+)=")]
    private static partial Regex PropertyOnCommandLine();

    /// <summary>A switch of msiexec.</summary>
    [GeneratedRegex(@"(?<=\s)/\S+")]
    private static partial Regex Switch();

    /// <summary>A property the package declares.</summary>
    [GeneratedRegex(@"<Property Id=""([A-Z_]+)""")]
    private static partial Regex DeclaredProperty();

    private static string Read(string path) => File.ReadAllText(Path.Combine(WorkingTree.Root, path));

    private static string Call(Regex call, string text)
    {
        Match match = call.Match(text);
        Assert.True(match.Success, "The msiexec call was not found.");
        return match.Value;
    }

    /// <summary>What the template names, on its set lines and on its msiexec call, that the package does not declare.</summary>
    private static string[] UnknownProperties(string template, string package)
    {
        HashSet<string> declared = [.. DeclaredProperty().Matches(package).Select(match => match.Groups[1].Value)];

        return [.. SetLine().Matches(template)
            .Concat(PassedProperty().Matches(template))
            .Select(match => match.Groups[1].Value)
            .Distinct()
            .Where(name => !declared.Contains(name))];
    }

    [Fact]
    public void Every_property_the_template_names_exists_in_the_package()
    {
        Assert.Empty(UnknownProperties(Read(Template), Read(Package)));
    }

    [Theory]
    [InlineData("rem set \"NOSUCHPROPERTY=1\"\r\n")]
    [InlineData("set \"NOSUCHPROPERTY=1\"\r\n")]
    [InlineData("msiexec.exe /i \"%package%\" NOSUCHPROPERTY=\"%NOSUCHPROPERTY%\"\r\n")]
    public void A_property_the_package_does_not_declare_is_reported(string line)
    {
        Assert.Equal(["NOSUCHPROPERTY"], UnknownProperties(Read(Template) + line, Read(Package)));
    }

    [Fact]
    public void Every_property_the_template_sets_reaches_msiexec_and_only_those()
    {
        string template = Read(Template);
        string call = Call(TemplateCall(), template);

        string[] set = [.. SetLine().Matches(template).Select(match => match.Groups[1].Value).Order(StringComparer.Ordinal)];
        string[] passed = [.. PassedProperty().Matches(call).Select(match => match.Groups[1].Value).Order(StringComparer.Ordinal)];

        Assert.Equal(set, passed);
    }

    [Fact]
    public void The_template_quotes_every_value_on_its_msiexec_call()
    {
        string call = Call(TemplateCall(), Read(Template));

        Assert.Equal(
            PropertyOnCommandLine().Count(call),
            PassedProperty().Count(call));
    }

    [Fact]
    public void The_template_gives_msiexec_what_the_guide_example_gives_it_in_the_same_order()
    {
        WorkingTree.RequireGuideSources();

        string call = Call(TemplateCall(), Read(Template));
        string example = Call(GuideCall(), Read(Guide));

        string[] given = [.. PropertyOnCommandLine().Matches(example).Select(match => match.Groups[1].Value)];
        string[] passed = [.. PropertyOnCommandLine().Matches(call).Select(match => match.Groups[1].Value)];

        Assert.Equal(given, passed.Take(given.Length));
        Assert.Equal(
            Switch().Matches(example).Select(match => match.Value),
            Switch().Matches(call).Select(match => match.Value));
    }

    /// <summary>The wildcard the template looks for its package with.</summary>
    [GeneratedRegex(@"^for %%P in \(""%~dp0([^""]+)""\) do", RegexOptions.Multiline)]
    private static partial Regex PackageWildcard();

    /// <summary>The name the build gives the release's package, its version left as <c>$version</c>.</summary>
    [GeneratedRegex(@"""name=(TameMyCerts\.Acme\.Server-\$version\.msi)""")]
    private static partial Regex ReleaseName();

    /// <summary>The plain name the build publishes the package under in the package registry.</summary>
    [GeneratedRegex(@"'(TameMyCerts\.Acme\.Server\.msi)'\s*=")]
    private static partial Regex RegistryName();

    private static string NameIn(Regex name, string text)
    {
        Match match = name.Match(text);
        Assert.True(match.Success, $"The build does not name the package as '{name}' expects.");
        return match.Groups[1].Value;
    }

    [Fact]
    public void The_template_finds_the_package_under_the_release_name_and_the_registry_name()
    {
        // A release attaches the MSI under its versioned name, and the run's artifact keeps that
        // name; the package registry holds the same file under a plain one. The template goes out
        // beside both, so it has to take either.
        Assert.SkipUnless(File.Exists(Path.Combine(WorkingTree.Root, Workflow)), "The build workflow is not part of this distribution.");

        string wildcard = NameIn(PackageWildcard(), Read(Template));
        string workflow = Read(Workflow);

        string release = NameIn(ReleaseName(), workflow).Replace("$version", "1.2.3.4", StringComparison.Ordinal);
        string registry = NameIn(RegistryName(), workflow);

        Assert.True(FileSystemName.MatchesSimpleExpression(wildcard, release), $"{wildcard} does not take {release}.");
        Assert.True(FileSystemName.MatchesSimpleExpression(wildcard, registry), $"{wildcard} does not take {registry}.");
        Assert.False(FileSystemName.MatchesSimpleExpression(wildcard, "TameMyCerts.msi"), $"{wildcard} takes an unrelated package.");
    }

    [Fact]
    public void The_template_holds_no_password()
    {
        Assert.DoesNotContain("ENROLLMENTPASSWORD", Read(Template), StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>The connection string the template comes with.</summary>
    [GeneratedRegex(@"^set ""CONNECTIONSTRING=([^""]*)""", RegexOptions.Multiline)]
    private static partial Regex PrefilledConnectionString();

    /// <summary>The guide's connection string for a SQL Server on the same host.</summary>
    [GeneratedRegex(@"The connection string for a SQL Server on the same host is\s+`([^`]+)`")]
    private static partial Regex SameHostConnectionString();

    [Fact]
    public void The_template_comes_with_the_guide_connection_string_for_a_sql_server_on_the_same_host()
    {
        WorkingTree.RequireGuideSources();

        Match sameHost = SameHostConnectionString().Match(Read(Guide));
        Match prefilled = PrefilledConnectionString().Match(Read(Template));

        Assert.True(sameHost.Success, "The guide gives no connection string for a SQL Server on the same host.");
        Assert.True(prefilled.Success, "The template sets no CONNECTIONSTRING.");
        Assert.Equal(sameHost.Groups[1].Value, prefilled.Groups[1].Value);
    }

    [Theory]
    [InlineData("SITEHOSTNAME is required")]
    [InlineData("CONNECTIONSTRING is required")]
    [InlineData("the host must be dedicated to it")]
    public void A_refusal_of_what_nobody_gave_names_the_template(string refusal)
    {
        // A double-click gives nothing at all, and which of these three it meets first is the
        // Windows Installer's business, so each of them has to say what to do.
        Match message = Regex.Match(Read(Package), $@"Message=""[^""]*{refusal}[^""]*""");

        Assert.True(message.Success, $"No launch condition says '{refusal}'.");
        Assert.Contains("Install-AcmeServer.cmd", message.Value, StringComparison.Ordinal);
    }
}
