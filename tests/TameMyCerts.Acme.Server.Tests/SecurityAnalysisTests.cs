using System.Xml.Linq;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests;

/// <summary>
/// The analyzers' whole security category holds for everything that ships, and a security rule is
/// switched off in one way only: at its site, with <c>[SuppressMessage("Security", ...)]</c> and a
/// Justification saying why (#1622).
/// </summary>
/// <remarks>
/// The build enforces the rules themselves, as errors. What it cannot see is a rule lowered on
/// purpose, which builds green: a <c>NoWarn</c>, a severity in an <c>.editorconfig</c>, a pragma, a
/// suppression with no reason. So the sources that build what ships, <c>src/</c> and the files above
/// it that apply to it, are read for each of those here. The tests below the first two show that
/// each way is caught, and that the allowed one is not.
/// </remarks>
public sealed class SecurityAnalysisTests
{
    /// <summary>The files at the root that apply to every project under <c>src/</c>.</summary>
    private static readonly string[] s_rootFiles =
        ["Directory.Build.props", "Directory.Build.targets", "Directory.Packages.props", ".editorconfig"];

    [Fact]
    public void Nothing_that_builds_what_ships_switches_a_security_rule_off_but_a_justified_suppression_at_its_site()
    {
        IEnumerable<string> files = Directory
            .EnumerateFiles(Path.Combine(WorkingTree.Root, "src"), "*", SearchOption.AllDirectories)
            .Where(file => !Path.GetRelativePath(WorkingTree.Root, file).Split(Path.DirectorySeparatorChar).Any(part => part is "bin" or "obj"))
            .Concat(s_rootFiles.Select(file => Path.Combine(WorkingTree.Root, file)).Where(File.Exists))
            .Concat(Directory.EnumerateFiles(WorkingTree.Root, "*.globalconfig"));

        List<string> findings = [.. files.SelectMany(file =>
            SecurityRuleSwitches.Find(Path.GetRelativePath(WorkingTree.Root, file).Replace('\\', '/'), File.ReadAllText(file)))];

        Assert.True(findings.Count == 0, string.Join(Environment.NewLine, findings));
    }

    [Fact]
    public void Every_project_under_src_builds_with_the_whole_security_category()
    {
        XElement properties = XDocument.Load(Path.Combine(WorkingTree.Root, "Directory.Build.props")).Root!;

        Assert.Equal("All", properties.Descendants("AnalysisModeSecurity").Single().Value);
        // Without a suffix, so that the mode is AnalysisModeSecurity's rather than AnalysisLevel's '-recommended'.
        Assert.Equal("10.0", properties.Descendants("AnalysisLevelSecurity").Single().Value);
    }

    [Theory]
    [InlineData("[SuppressMessage(\"Security\", \"CA5394:Do not use insecure randomness\")]")]
    [InlineData("[SuppressMessage(\"Security\", \"CA5394\", Justification = \"\")]")]
    [InlineData("[SuppressMessage(\"Security\", \"CA5394\", Justification = \"  \" + \"\")]")]
    [InlineData("[SuppressMessage(\"Security\", \"CA5394\", Justification = Reasons.Randomness)]")]
    [InlineData("[System.Diagnostics.CodeAnalysis.SuppressMessageAttribute(\"Security\", \"CA5394\")]")]
    [InlineData("[SuppressMessage(\"Microsoft.Security\", \"CA3075\", MessageId = \"x\")]")]
    [InlineData("[SuppressMessage(\"Usage\", \"CA2100:Review SQL queries\")]")]
    [InlineData("[assembly: SuppressMessage(\n    \"Security\",\n    \"CA5359\",\n    Scope = \"member\")]")]
    public void A_security_suppression_without_a_justification_at_its_site_is_a_finding(string attribute)
    {
        string finding = Assert.Single(SecurityRuleSwitches.Find("src/A.cs", $"namespace A;\n\n{attribute}\npublic sealed class B;\n"));

        Assert.StartsWith("src/A.cs:3: the security suppression of ", finding, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("[SuppressMessage(\"Security\", \"CA5394:Do not use insecure randomness\", Justification = \"Spreads load (ADR 0005).\")]")]
    [InlineData("[SuppressMessage(\n    \"Security\",\n    \"CA5359\",\n    Justification = \"Deliberate: \" +\n        \"RFC 8737 §4 (a, b).\")]")]
    [InlineData("[SuppressMessage(\"Security\", \"CA5394\", Justification = @\"Verbatim, with \"\"quotes\"\".\")]")]
    [InlineData("[SuppressMessage(\"Security\", \"CA5394\", Justification = \"\"\"Raw, \"quoted\".\"\"\")]")]
    [InlineData("[SuppressMessage(\"Performance\", \"CA1822:Mark members as static\")]")]
    [InlineData("// [SuppressMessage(\"Security\", \"CA5394\")] in a comment\n/* [SuppressMessage(\"Security\", \"CA5394\")] */")]
    [InlineData("private const string Text = \"[SuppressMessage(\\\"Security\\\", \\\"CA5394\\\")]\";")]
    [InlineData("[UnconditionalSuppressMessage(\"Trimming\", \"IL2026\")]")]
    public void A_justified_security_suppression_and_anything_that_is_none_is_not_a_finding(string code) =>
        Assert.Empty(SecurityRuleSwitches.Find("src/A.cs", $"namespace A;\n\n{code}\npublic sealed class B;\n"));

    [Theory]
    [InlineData("#pragma warning disable CA5394", "CA5394")]
    [InlineData("    #pragma warning disable CS0618, CA2100 // why", "CA2100")]
    [InlineData("#pragma warning disable CA3075\r", "CA3075")]
    public void A_pragma_that_disables_a_security_rule_is_a_finding(string pragma, string rule)
    {
        string finding = Assert.Single(SecurityRuleSwitches.Find("src/A.cs", $"namespace A;\n{pragma}\n"));

        Assert.Equal($"src/A.cs:2: #pragma warning disable {rule} switches a security rule off; " +
            "suppress it with [SuppressMessage(\"Security\", ...)] and a Justification instead.", finding);
    }

    [Fact]
    public void A_pragma_that_disables_every_rule_is_a_finding() =>
        Assert.Equal(
            ["src/A.cs:2: #pragma warning disable without a rule switches off every rule, the security rules with it."],
            SecurityRuleSwitches.Find("src/A.cs", "namespace A;\n#pragma warning disable // everything\n"));

    [Theory]
    [InlineData("#pragma warning disable CS0618, SYSLIB0039")]
    [InlineData("#pragma warning restore CA5394")]
    [InlineData("// #pragma warning disable CA5394")]
    [InlineData("const string S = @\"\n#pragma warning disable CA5394\n\";")]
    public void A_pragma_that_leaves_the_security_rules_on_is_not_a_finding(string code) =>
        Assert.Empty(SecurityRuleSwitches.Find("src/A.cs", $"namespace A;\n{code}\n"));

    [Theory]
    [InlineData("src/A/A.csproj", "<NoWarn>$(NoWarn);CS1591;CA5394</NoWarn>", "NoWarn lists the security rule CA5394")]
    [InlineData("Directory.Build.props", "<NoWarn>CA2100,CA1707</NoWarn>", "NoWarn lists the security rule CA2100")]
    [InlineData("src/A/Directory.Build.targets", "<WarningsNotAsErrors>CA3075</WarningsNotAsErrors>", "WarningsNotAsErrors lists the security rule CA3075")]
    [InlineData("src/A/A.csproj", "<AnalysisModeSecurity>Default</AnalysisModeSecurity>", "AnalysisModeSecurity is 'Default'")]
    [InlineData("src/A/A.csproj", "<AnalysisModeSecurity>Recommended</AnalysisModeSecurity>", "AnalysisModeSecurity is 'Recommended'")]
    [InlineData("src/A/A.csproj", "<AnalysisLevelSecurity>10.0-minimum</AnalysisLevelSecurity>", "AnalysisLevelSecurity is '10.0-minimum'")]
    [InlineData("src/A/A.csproj", "<AnalysisLevelSecurity>none</AnalysisLevelSecurity>", "AnalysisLevelSecurity is 'none'")]
    [InlineData("src/A/A.csproj", "<RunAnalyzers>false</RunAnalyzers>", "RunAnalyzers is 'false'")]
    [InlineData("src/A/A.csproj", "<RunAnalyzersDuringBuild>false</RunAnalyzersDuringBuild>", "RunAnalyzersDuringBuild is 'false'")]
    [InlineData("src/A/A.csproj", "<EnableNETAnalyzers>False</EnableNETAnalyzers>", "EnableNETAnalyzers is 'False'")]
    [InlineData("src/A/A.csproj", "<SkipGlobalAnalyzerConfigForPackage>true</SkipGlobalAnalyzerConfigForPackage>", "SkipGlobalAnalyzerConfigForPackage is 'true'")]
    public void A_project_property_that_lowers_a_security_rule_is_a_finding(string path, string property, string expected)
    {
        string finding = Assert.Single(SecurityRuleSwitches.Find(path, $"<Project>\n  <PropertyGroup>\n    {property}\n  </PropertyGroup>\n</Project>\n"));

        Assert.StartsWith($"{path}:3: {expected}", finding, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("<NoWarn>$(NoWarn);CS1591;CA1707</NoWarn>")]
    [InlineData("<AnalysisModeSecurity>All</AnalysisModeSecurity>")]
    [InlineData("<AnalysisLevelSecurity>10.0</AnalysisLevelSecurity>")]
    [InlineData("<RunAnalyzers>true</RunAnalyzers>")]
    [InlineData("<SkipGlobalAnalyzerConfigForPackage>false</SkipGlobalAnalyzerConfigForPackage>")]
    public void A_project_property_that_leaves_the_security_rules_on_is_not_a_finding(string property) =>
        Assert.Empty(SecurityRuleSwitches.Find("src/A/A.csproj", $"<Project><PropertyGroup>{property}</PropertyGroup></Project>"));

    [Theory]
    [InlineData(".editorconfig", "dotnet_diagnostic.CA5394.severity = none")]
    [InlineData("src/A/.editorconfig", "dotnet_diagnostic.ca2100.severity = suggestion")]
    [InlineData("src/A/.editorconfig", "dotnet_diagnostic.CA3075.severity = silent")]
    [InlineData("src/A/.editorconfig", "dotnet_diagnostic.CA5359.severity = default")]
    [InlineData("analyzers.globalconfig", "dotnet_analyzer_diagnostic.category-Security.severity = none")]
    [InlineData("src/A/.editorconfig", "dotnet_analyzer_diagnostic.severity = suggestion")]
    public void An_analyzer_configuration_that_lowers_a_security_rule_is_a_finding(string path, string entry)
    {
        string finding = Assert.Single(SecurityRuleSwitches.Find(path, $"root = true\n[*.cs]\n{entry}\n"));

        Assert.StartsWith($"{path}:3: ", finding, StringComparison.Ordinal);
        Assert.EndsWith("lowers a security rule below an error.", finding, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("dotnet_diagnostic.IDE1006.severity = none")]
    [InlineData("dotnet_diagnostic.CA1707.severity = none")]
    [InlineData("dotnet_diagnostic.CA5394.severity = error")]
    [InlineData("dotnet_analyzer_diagnostic.category-Style.severity = none")]
    [InlineData("dotnet_analyzer_diagnostic.category-Security.severity = warning")]
    [InlineData("# dotnet_diagnostic.CA5394.severity = none")]
    public void An_analyzer_configuration_that_leaves_the_security_rules_on_is_not_a_finding(string entry) =>
        Assert.Empty(SecurityRuleSwitches.Find("src/A/.editorconfig", $"[*.cs]\n{entry}\n"));

    [Theory]
    [InlineData("src/A/README.md")]
    [InlineData("src/A/appsettings.json")]
    public void A_file_that_cannot_switch_a_rule_off_is_not_read(string path) =>
        Assert.Empty(SecurityRuleSwitches.Find(path, "#pragma warning disable CA5394\n<NoWarn>CA5394</NoWarn>\ndotnet_diagnostic.CA5394.severity = none\n"));
}
