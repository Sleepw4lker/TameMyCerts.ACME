using System.Security.AccessControl;
using System.Security.Principal;

namespace TameMyCerts.Acme.Server.Tests.Logging;

/// <summary>
/// A directory the test's own identity may write to but not list, as when an administrator points
/// the Diagnostic Log at a directory whose ACL grants the Enrollment Identity write and nothing
/// else. The denial goes when this is disposed, so that the directory can be deleted.
/// </summary>
public sealed class ListingDenied : IDisposable
{
    private readonly DirectoryInfo _directory;
    private readonly FileSystemAccessRule _rule = new(
        WindowsIdentity.GetCurrent().User!,
        FileSystemRights.ListDirectory,
        InheritanceFlags.None,
        PropagationFlags.None,
        AccessControlType.Deny);

    private ListingDenied(string directory)
    {
        _directory = new DirectoryInfo(directory);
        DirectorySecurity security = _directory.GetAccessControl();
        security.AddAccessRule(_rule);
        _directory.SetAccessControl(security);
    }

    /// <summary>Denies listing <paramref name="directory"/>, which must exist, until disposed.</summary>
    public static ListingDenied On(string directory) => new(directory);

    public void Dispose()
    {
        DirectorySecurity security = _directory.GetAccessControl();
        security.RemoveAccessRuleSpecific(_rule);
        _directory.SetAccessControl(security);
    }
}
