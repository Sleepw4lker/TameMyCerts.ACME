namespace TameMyCerts.Acme.Installer.CustomActions;

/// <summary>
/// What <see cref="AuditChannelFolders"/> needs of the host: the file system under the installation
/// folder, and <c>wevtutil.exe</c>. The custom actions' own implementation holds no logic.
/// </summary>
public interface IAuditChannelHost
{
    /// <summary>The folders directly inside this one, by full path.</summary>
    /// <param name="parent">The folder to list.</param>
    /// <returns>Its subfolders; none when it does not exist.</returns>
    IReadOnlyList<string> ListFolders(string parent);

    /// <summary>Deletes a folder and everything in it.</summary>
    /// <param name="folder">The folder's full path.</param>
    /// <exception cref="IOException">A file in it is held open.</exception>
    /// <exception cref="UnauthorizedAccessException">A file in it is mapped by a process, or may not be deleted.</exception>
    void DeleteFolder(string folder);

    /// <summary>Whether a file exists.</summary>
    /// <param name="path">The file's full path.</param>
    /// <returns><see langword="true"/> when it does.</returns>
    bool FileExists(string path);

    /// <summary>Runs <c>wevtutil.exe</c> with these arguments and waits for it to end.</summary>
    /// <param name="arguments">The arguments, as wevtutil reads them.</param>
    /// <returns>Its exit code and what it printed.</returns>
    WevtutilOutput RunWevtutil(string arguments);
}
