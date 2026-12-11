namespace TameMyCerts.Acme.Installer.CustomActions;

/// <summary>
/// What the check of the ASP.NET Core Module's registration found, and what the installation log
/// is told about it.
/// </summary>
public sealed class RegistrationFinding
{
    private RegistrationFinding(bool permitsInstallation, string explanation)
    {
        PermitsInstallation = permitsInstallation;
        Explanation = explanation;
    }

    /// <summary>
    /// Whether the installation may go ahead: the module is registered, or the configuration could
    /// not be read and the check failed open.
    /// </summary>
    public bool PermitsInstallation { get; }

    /// <summary>One sentence for the installation log.</summary>
    public string Explanation { get; }

    /// <summary>The configuration was read: the module is registered when both entries are there.</summary>
    /// <param name="moduleListed">Whether the global modules list the module.</param>
    /// <param name="sectionDeclared">Whether the section <c>system.webServer/aspNetCore</c> is declared.</param>
    /// <returns>The finding.</returns>
    public static RegistrationFinding Read(bool moduleListed, bool sectionDeclared)
    {
        bool registered = moduleListed && sectionDeclared;
        string module = moduleListed ? "lists" : "does not list";
        string section = sectionDeclared ? "declares" : "does not declare";
        string verdict = registered ? "is registered" : "is not registered";
        return new RegistrationFinding(registered,
            $"applicationHost.config {module} the global module {AspNetCoreModuleRegistration.ModuleName} " +
            $"and {section} the section system.webServer/aspNetCore: the ASP.NET Core Module {verdict} with IIS.");
    }

    /// <summary>
    /// The configuration could not be read or parsed. The installation is permitted, because the
    /// check must never refuse it only for not being able to look.
    /// </summary>
    /// <param name="reason">Why it could not be read.</param>
    /// <returns>The finding.</returns>
    public static RegistrationFinding Unread(string reason) =>
        new(true,
            $"applicationHost.config could not be read ({reason}), so the registration of the ASP.NET Core " +
            "Module with IIS is not checked and does not refuse the installation.");
}
