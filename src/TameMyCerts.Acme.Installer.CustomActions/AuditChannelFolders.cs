using System.Globalization;

namespace TameMyCerts.Acme.Installer.CustomActions;

/// <summary>
/// The audit channel's manifest and resource library in a folder per product version,
/// <c>AuditChannel\&lt;ProductVersion&gt;</c> under the installation folder (issue 1794, ADR 0023):
/// removing the folders of earlier versions once this one is registered, and registering the earlier
/// folder again when an installation that registered this one rolls back.
/// </summary>
/// <remarks>
/// The Event Log service loads the resource library of the registered manifest into its own
/// process. An upgrade that overwrote a library it holds would have Restart Manager shut the
/// service down, so every version installs to a path of its own and nothing the service may hold is
/// ever overwritten. What is left is the earlier versions' folders: the package keeps them on an
/// uninstall, because the surviving registration names one of them, so the package's own install
/// removes them once its registration names another.
/// </remarks>
public static class AuditChannelFolders
{
    /// <summary>
    /// Deletes every version's folder beside the one this installation registered. A folder whose
    /// files are still held, by the Event Log service or anything else, is left and logged, and the
    /// next installation or repair tries again; nothing is ever scheduled for deletion at a restart,
    /// so a held folder never asks for one.
    /// </summary>
    /// <param name="currentFolder">
    /// The folder of the version being installed, as the Windows Installer resolves the directory:
    /// with a trailing backslash.
    /// </param>
    /// <param name="host">The file system.</param>
    /// <returns>The lines for the installation log.</returns>
    public static IReadOnlyList<string> RemoveEarlierVersions(string currentFolder, IAuditChannelHost host)
    {
        string trimmed = (currentFolder ?? string.Empty).TrimEnd('\\', '/');
        string? parent = trimmed.Length == 0 ? null : Path.GetDirectoryName(trimmed);
        if (parent is null || parent.Length == 0)
        {
            return [$"No version folder was named (\"{currentFolder}\"), so none was removed."];
        }

        string current = Path.GetFileName(trimmed);
        var log = new List<string>();
        foreach (string folder in host.ListFolders(parent))
        {
            string name = Path.GetFileName(folder);

            // Only a version's folder, and never the one just registered. Anything else here is not
            // the package's to delete.
            if (string.Equals(name, current, StringComparison.OrdinalIgnoreCase) || !Version.TryParse(name, out _))
            {
                continue;
            }

            try
            {
                host.DeleteFolder(folder);
                log.Add($"Removed {folder}, which the registration no longer names.");
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                log.Add($"Left {folder}, whose files are still held ({exception.Message.Trim()}); " +
                    "the next installation or repair removes it.");
            }
        }

        if (log.Count == 0)
        {
            log.Add($"No folder of an earlier version is in {parent}.");
        }

        return log;
    }

    /// <summary>
    /// Registers the manifest again from the folder the registration named before this
    /// installation, when the installation rolls back after registering its own: the rollback
    /// removes the new version's folder, and a registration left naming it would render no event.
    /// </summary>
    /// <param name="previousLibrary">
    /// The resource library the registration named before, as the package's registry search read it:
    /// a value of the type that expands environment variables starts with <c>#%</c>.
    /// </param>
    /// <param name="host">The file system and wevtutil.</param>
    /// <returns>The lines for the installation log.</returns>
    public static IReadOnlyList<string> RestoreRegistration(string previousLibrary, IAuditChannelHost host)
    {
        string library = previousLibrary ?? string.Empty;
        if (library.StartsWith("#%", StringComparison.Ordinal))
        {
            library = library.Substring(2);
        }

        library = Environment.ExpandEnvironmentVariables(library);
        if (library.Length == 0)
        {
            return ["No earlier registration named a resource library, so none was restored."];
        }

        // The manifest lies beside the library in every layout the package has had.
        string manifest = Path.ChangeExtension(library, ".man");
        if (!host.FileExists(library) || !host.FileExists(manifest))
        {
            return [$"The earlier registration was not restored: {manifest} or {library} is no longer there."];
        }

        WevtutilOutput registered = host.RunWevtutil($"im \"{manifest}\" \"/rf:{library}\" \"/mf:{library}\"");
        return registered.ExitCode == 0
            ? [$"Registered {manifest} again, with {library}."]
            : [$"The earlier registration was not restored: wevtutil ended with {registered.ExitCode.ToString(CultureInfo.InvariantCulture)} ({registered.Text.Trim()})."];
    }
}
