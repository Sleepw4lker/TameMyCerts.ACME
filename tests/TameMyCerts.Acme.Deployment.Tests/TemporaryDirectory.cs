using System.Security.AccessControl;
using System.Security.Principal;

namespace TameMyCerts.Acme.Deployment.Tests;

/// <summary>A directory of its own for one test, gone when the test is.</summary>
public sealed class TemporaryDirectory : IDisposable
{
    public TemporaryDirectory() =>
        Path = Directory.CreateDirectory(
            System.IO.Path.Combine(System.IO.Path.GetTempPath(), "tamemycerts-acme-deployment", Guid.NewGuid().ToString("N")))
            .FullName;

    public string Path { get; }

    public void Dispose()
    {
        try
        {
            Delete(new DirectoryInfo(Path));
        }
        catch (UnauthorizedAccessException)
        {
            // A test that withdrew the running account's entry from a directory's list took away its
            // own right to delete it. The owner may always change the list, so give the entry back.
            GiveBackAccess(new DirectoryInfo(Path));
            Delete(new DirectoryInfo(Path));
        }
    }

    private static void Delete(DirectoryInfo directory)
    {
        // A junction is unlinked on its own first. Deleting the tree in one call asks the mount point
        // manager to unmount every junction in it, which refuses one that is no volume's: with access
        // denied unelevated and "The parameter is incorrect" elevated, after the link is gone either way.
        UnlinkJunctions(directory);
        directory.Delete(recursive: true);
    }

    private static void UnlinkJunctions(DirectoryInfo directory)
    {
        foreach (DirectoryInfo child in directory.EnumerateDirectories())
        {
            if (child.Attributes.HasFlag(FileAttributes.ReparsePoint))
            {
                // Not recursive: this removes the link and leaves what it points to alone.
                child.Delete();
            }
            else
            {
                UnlinkJunctions(child);
            }
        }
    }

    private static void GiveBackAccess(DirectoryInfo directory)
    {
        DirectorySecurity security = directory.GetAccessControl();
        security.AddAccessRule(new FileSystemAccessRule(
            WindowsIdentity.GetCurrent().User!,
            FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        directory.SetAccessControl(security);

        foreach (DirectoryInfo child in directory.EnumerateDirectories())
        {
            GiveBackAccess(child);
        }
    }
}
