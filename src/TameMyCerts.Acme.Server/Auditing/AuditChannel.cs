namespace TameMyCerts.Acme.Server.Auditing;

/// <summary>
/// The Windows Event Log channels of the ACME Server's provider (ADR 0023): the Operational channel
/// Audit Events go to and the Admin channel Admin Events go to, both declared by one manifest that
/// is generated from <see cref="AuditEventSource"/>, committed under <c>AuditChannel/</c> in this
/// project, and registered by the installer.
/// </summary>
public static class AuditChannel
{
    /// <summary>The ETW provider's name. Also the prefix of the channel's, as Windows conventions have it.</summary>
    public const string ProviderName = "TameMyCerts-ACME";

    /// <summary>
    /// The provider's identifier, pinned rather than derived from the name, because the registered
    /// manifest binds by it (ADR 0023).
    /// </summary>
    public const string ProviderGuid = "5d1a9e3c-7b64-4c0e-9a51-3f2b8e6d4a17";

    /// <summary>The audit channel as Event Viewer and <c>Get-WinEvent -LogName</c> name it.</summary>
    public const string ChannelName = ProviderName + "/Operational";

    /// <summary>The Admin channel as Event Viewer and <c>Get-WinEvent -LogName</c> name it (ADR 0009).</summary>
    public const string AdminChannelName = ProviderName + "/Admin";

    /// <summary>The committed manifest, in the installed version's folder (ADR 0023).</summary>
    public const string ManifestFileName = "TameMyCerts.Acme.AuditChannel.man";

    /// <summary>The committed resource library the manifest's messages and templates are compiled into, beside the manifest.</summary>
    public const string ResourceLibraryFileName = "TameMyCerts.Acme.AuditChannel.dll";

    /// <summary>
    /// The resource library's path the committed manifest names: the default installation folder.
    /// No registration relies on it. The installer installs the library in a folder of the
    /// version's own, <c>AuditChannel\&lt;ProductVersion&gt;</c> under the installation folder, and
    /// overrides this path with <c>wevtutil</c>'s <c>/rf</c> and <c>/mf</c> naming that folder
    /// (ADR 0023); a version cannot be part of a manifest generated once and committed.
    /// </summary>
    public const string DefaultResourceLibraryPath = @"%ProgramFiles%\TameMyCerts\ACME-Server\" + ResourceLibraryFileName;
}
