namespace TameMyCerts.Acme.Domain.Configuration;

/// <summary>
/// The names an installation and the ACME Server have to agree on: the settings keys the
/// deployment tool writes and the ACME Server binds, and the default Diagnostic Log directory the
/// installer creates and the ACME Server writes to. Defined once, here, because a copy that drifted
/// would fail silently: a key written that nothing reads, or a default directory whose two product
/// directories above it are no longer recognised and so no longer hardened (ADR 0030).
/// </summary>
/// <remarks>
/// <c>appsettings.json</c> and the installer's package spell the same values in their own syntax;
/// a fast-suite test holds them to these.
/// </remarks>
public static class DeploymentSettings
{
    /// <summary>The configuration section every ACME Server setting is under.</summary>
    public const string Section = "Acme";

    /// <summary>The canonical base URL clients reach the ACME Server on.</summary>
    public const string BaseUrlKey = Section + ":BaseUrl";

    /// <summary>The connection string of the ACME Server's database.</summary>
    public const string ConnectionStringKey = Section + ":ConnectionString";

    /// <summary>The section of the Diagnostic Log's settings.</summary>
    public const string DiagnosticLogSection = Section + ":DiagnosticLog";

    /// <summary>The directory the Diagnostic Log is written to.</summary>
    public const string DiagnosticLogDirectoryKey = DiagnosticLogSection + ":Directory";

    /// <summary>The product's directory under the machine's program data.</summary>
    public const string ProductDirectoryName = "TameMyCerts";

    /// <summary>The ACME Server's directory inside <see cref="ProductDirectoryName"/>.</summary>
    public const string ServerDirectoryName = "ACME-Server";

    /// <summary>The Diagnostic Log's default directory inside <see cref="ServerDirectoryName"/>.</summary>
    public const string LogDirectoryName = "logs";
}
