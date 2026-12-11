using System.Xml;
using System.Xml.Linq;
using System.Xml.XPath;

namespace TameMyCerts.Acme.Installer.CustomActions;

/// <summary>
/// Whether IIS's own configuration registers the ASP.NET Core Module (issue 1323).
/// </summary>
/// <remarks>
/// The .NET Windows Server Hosting bundle lays down the module's files and the runtime whatever the
/// order of installation, but registers the module with IIS only if IIS is already there. Two
/// entries in <c>applicationHost.config</c> are that registration: the global module
/// <c>AspNetCoreModuleV2</c> and the declaration of the section <c>system.webServer/aspNetCore</c>.
/// Without the declaration IIS rejects the shipped <c>web.config</c> with a 500.19; without the
/// module nothing hosts the application. An IIS installed after the bundle, or installed again,
/// has neither, and a repair of the bundle writes both. The schema file
/// <c>aspnetcore_schema_v2.xml</c> was measured on such a host and is there in both states, so it
/// tells them apart no better than the module's own library does.
/// </remarks>
public static class AspNetCoreModuleRegistration
{
    /// <summary>The name the Hosting bundle registers the module under.</summary>
    public const string ModuleName = "AspNetCoreModuleV2";

    private const string ModuleEntry =
        "/configuration/system.webServer/globalModules/add[@name='" + ModuleName + "']";

    private const string SectionDeclaration =
        "/configuration/configSections/sectionGroup[@name='system.webServer']/section[@name='aspNetCore']";

    /// <summary>
    /// The path of IIS's configuration as a process of this bitness reaches it.
    /// </summary>
    /// <param name="windowsFolder">The Windows folder.</param>
    /// <param name="is64BitProcess">
    /// Whether the process is 64-bit. A 32-bit one would find System32 redirected to SysWOW64, where
    /// IIS keeps no configuration, so it asks for the 64-bit folder by its alias.
    /// </param>
    /// <returns>The path of <c>applicationHost.config</c>.</returns>
    public static string ConfigurationPath(string windowsFolder, bool is64BitProcess) =>
        Path.Combine(windowsFolder, is64BitProcess ? "System32" : "Sysnative", "inetsrv", "config",
            "applicationHost.config");

    /// <summary>
    /// Reads IIS's configuration and says whether the installation may go ahead.
    /// </summary>
    /// <param name="openConfiguration">Opens <c>applicationHost.config</c> for reading.</param>
    /// <returns>
    /// What was found. It permits the installation when the module is registered, and also when
    /// the configuration cannot be read or parsed: the check fails open, so that it never blocks an
    /// installation only because it could not look. Only administrators can read the folder, and a
    /// non-elevated pass of the installer's user interface may run it.
    /// </returns>
    public static RegistrationFinding Inspect(Func<Stream> openConfiguration)
    {
        XDocument configuration;
        try
        {
            using Stream stream = openConfiguration();
            // IIS's configuration carries no document type, and nothing in it is to be fetched.
            var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };
            using var reader = XmlReader.Create(stream, settings);
            configuration = XDocument.Load(reader);
        }
        catch (IOException exception)
        {
            return RegistrationFinding.Unread(exception.Message);
        }
        catch (UnauthorizedAccessException exception)
        {
            return RegistrationFinding.Unread(exception.Message);
        }
        catch (XmlException exception)
        {
            return RegistrationFinding.Unread(exception.Message);
        }

        bool moduleListed = configuration.XPathSelectElement(ModuleEntry) is not null;
        bool sectionDeclared = configuration.XPathSelectElement(SectionDeclaration) is not null;
        return RegistrationFinding.Read(moduleListed, sectionDeclared);
    }
}
