using System.Text;

namespace TameMyCerts.Acme.Installer.CustomActions.Tests;

/// <summary>
/// The installer refuses a host whose IIS does not know the ASP.NET Core Module, which is what a
/// Hosting bundle installed before IIS leaves (issue 1323), and never refuses one only because it
/// could not read IIS's configuration.
/// </summary>
public sealed class AspNetCoreModuleRegistrationTests
{
    private const string SectionDeclaration = """
            <sectionGroup name="system.webServer">
              <section name="asp" overrideModeDefault="Deny" />
              <section name="aspNetCore" overrideModeDefault="Allow" />
            </sectionGroup>
        """;

    private const string ModuleEntry = """
              <add name="AspNetCoreModuleV2" image="%ProgramFiles%\IIS\Asp.Net Core Module\V2\aspnetcorev2.dll" />
        """;

    [Fact]
    public void A_configuration_that_lists_the_module_and_declares_its_section_permits_the_installation()
    {
        RegistrationFinding finding = Inspect(Configuration(SectionDeclaration, ModuleEntry));

        Assert.True(finding.PermitsInstallation);
        Assert.Equal(
            "applicationHost.config lists the global module AspNetCoreModuleV2 and declares the section " +
            "system.webServer/aspNetCore: the ASP.NET Core Module is registered with IIS.",
            finding.Explanation);
    }

    [Fact]
    public void A_configuration_of_an_IIS_installed_after_the_Hosting_bundle_refuses_it()
    {
        // Neither entry: what a fresh IIS has, whatever the bundle laid down before it.
        RegistrationFinding finding = Inspect(Configuration(sections: "", modules: ""));

        Assert.False(finding.PermitsInstallation);
        Assert.Equal(
            "applicationHost.config does not list the global module AspNetCoreModuleV2 and does not declare " +
            "the section system.webServer/aspNetCore: the ASP.NET Core Module is not registered with IIS.",
            finding.Explanation);
    }

    [Fact]
    public void The_section_declared_without_the_module_refuses_it()
    {
        RegistrationFinding finding = Inspect(Configuration(SectionDeclaration, modules: ""));

        Assert.False(finding.PermitsInstallation);
        Assert.Contains("does not list the global module AspNetCoreModuleV2 and declares the section", finding.Explanation,
            StringComparison.Ordinal);
    }

    [Fact]
    public void The_module_listed_without_its_section_refuses_it()
    {
        // IIS would answer every request with a 500.19, because it does not know the aspNetCore
        // section of the shipped web.config.
        RegistrationFinding finding = Inspect(Configuration(sections: "", ModuleEntry));

        Assert.False(finding.PermitsInstallation);
        Assert.Contains("lists the global module AspNetCoreModuleV2 and does not declare the section", finding.Explanation,
            StringComparison.Ordinal);
    }

    [Fact]
    public void A_module_of_another_name_is_not_the_registration()
    {
        // The first version of the module, beside the real section, so that only the module's
        // name decides.
        const string otherModule = """
                  <add name="AspNetCoreModule" image="%SystemRoot%\system32\inetsrv\aspnetcore.dll" />
            """;

        RegistrationFinding finding = Inspect(Configuration(SectionDeclaration, otherModule));

        Assert.False(finding.PermitsInstallation);
        Assert.Contains("does not list the global module AspNetCoreModuleV2 and declares the section", finding.Explanation,
            StringComparison.Ordinal);
    }

    [Fact]
    public void A_section_of_another_group_is_not_the_registration()
    {
        // An aspNetCore section outside system.webServer, beside the real module, so that only the
        // section's group decides.
        const string otherGroup = """
                <sectionGroup name="system.applicationHost">
                  <section name="aspNetCore" />
                </sectionGroup>
            """;

        RegistrationFinding finding = Inspect(Configuration(otherGroup, ModuleEntry));

        Assert.False(finding.PermitsInstallation);
        Assert.Contains("lists the global module AspNetCoreModuleV2 and does not declare the section", finding.Explanation,
            StringComparison.Ordinal);
    }

    [Fact]
    public void A_malformed_configuration_permits_the_installation_and_says_it_was_not_checked()
    {
        RegistrationFinding finding = Inspect("<configuration><configSections>");

        Assert.True(finding.PermitsInstallation);
        Assert.StartsWith("applicationHost.config could not be read (", finding.Explanation, StringComparison.Ordinal);
        Assert.EndsWith(
            "so the registration of the ASP.NET Core Module with IIS is not checked and does not refuse the installation.",
            finding.Explanation, StringComparison.Ordinal);
    }

    [Fact]
    public void A_configuration_with_a_document_type_is_not_parsed_and_permits_the_installation()
    {
        string withDocumentType = Configuration(SectionDeclaration, ModuleEntry).Replace(
            "<configuration>", "<!DOCTYPE configuration [<!ENTITY x \"y\">]><configuration>", StringComparison.Ordinal);

        RegistrationFinding finding = Inspect(withDocumentType);

        Assert.True(finding.PermitsInstallation);
        Assert.StartsWith("applicationHost.config could not be read (", finding.Explanation, StringComparison.Ordinal);
    }

    [Fact]
    public void A_configuration_the_installer_may_not_read_permits_the_installation_and_says_why()
    {
        // Only administrators can read inetsrv\config, and a non-elevated pass of the user
        // interface may run the check: the check fails open.
        RegistrationFinding finding = AspNetCoreModuleRegistration.Inspect(
            () => throw new UnauthorizedAccessException("Access to the path is denied."));

        Assert.True(finding.PermitsInstallation);
        Assert.Contains("(Access to the path is denied.)", finding.Explanation, StringComparison.Ordinal);
    }

    [Fact]
    public void A_missing_configuration_permits_the_installation_and_leaves_IIS_to_its_own_launch_condition()
    {
        string missing = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"), "applicationHost.config");

        RegistrationFinding finding = AspNetCoreModuleRegistration.Inspect(() => File.OpenRead(missing));

        Assert.True(finding.PermitsInstallation);
        Assert.StartsWith("applicationHost.config could not be read (", finding.Explanation, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(true, @"C:\Windows\System32\inetsrv\config\applicationHost.config")]
    [InlineData(false, @"C:\Windows\Sysnative\inetsrv\config\applicationHost.config")]
    public void The_configuration_is_read_from_the_64_bit_system_folder_whatever_the_process(
        bool is64BitProcess, string expected)
    {
        Assert.Equal(expected, AspNetCoreModuleRegistration.ConfigurationPath(@"C:\Windows", is64BitProcess));
    }

    private static RegistrationFinding Inspect(string configuration) =>
        AspNetCoreModuleRegistration.Inspect(() => new MemoryStream(Encoding.UTF8.GetBytes(configuration)));

    // The shape of applicationHost.config, cut down to the parts the check reads and a neighbour of
    // each. The module's entry under location is how a site is allowed to use it, not its
    // registration, so it is there in every case.
    private static string Configuration(string sections, string modules) => $"""
        <?xml version="1.0" encoding="UTF-8"?>
        <configuration>
          <configSections>
            <sectionGroup name="system.applicationHost">
              <section name="applicationPools" allowDefinition="AppHostOnly" overrideModeDefault="Deny" />
            </sectionGroup>
        {sections}
          </configSections>
          <system.webServer>
            <globalModules>
              <add name="UriCacheModule" image="%windir%\System32\inetsrv\cachuri.dll" />
        {modules}
            </globalModules>
          </system.webServer>
          <location path="" overrideMode="Allow">
            <system.webServer>
              <modules>
                <add name="AspNetCoreModuleV2" lockItem="true" />
              </modules>
            </system.webServer>
          </location>
        </configuration>
        """;
}
