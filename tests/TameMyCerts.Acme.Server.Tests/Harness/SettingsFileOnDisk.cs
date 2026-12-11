using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Primitives;
using TameMyCerts.Acme.Server.Composition;

namespace TameMyCerts.Acme.Server.Tests.Harness;

/// <summary>
/// A settings file in a folder of its own, whose saves the test makes and announces: the file is
/// real, and only the file watcher is replaced, so that a save is heard at once rather than after
/// the operating system's notification.
/// </summary>
public sealed class SettingsFileOnDisk : IFileProvider, IDisposable
{
    public const string Name = "appsettings.Production.json";

    private readonly string _directory = Directory.CreateTempSubdirectory("tmc-acme-settings-").FullName;
    private readonly PhysicalFileProvider _files;
    private readonly bool _optional;
    private CancellationTokenSource _watch = new();

    /// <param name="contents">What the file holds at first.</param>
    /// <param name="optional">Whether the source is optional, as the host's own are; required by default.</param>
    public SettingsFileOnDisk(string contents, bool optional = false)
    {
        _optional = optional;
        File.WriteAllText(FullName, contents);
        _files = new PhysicalFileProvider(_directory);
    }

    /// <summary>The file read the way the ACME Server reads its own: watched, and required unless the file was made optional.</summary>
    public SettingsFileSource Source(bool watched = true) => new()
    {
        FileProvider = this,
        Path = Name,
        Optional = _optional,
        ReloadDelay = 0,
        WatchForChanges = watched,
    };

    /// <summary>Writes the file, and has the watcher report the change.</summary>
    public void Save(string contents)
    {
        File.WriteAllText(FullName, contents);
        Changed();
    }

    /// <summary>Deletes the file, and has the watcher report the change.</summary>
    public void Delete()
    {
        File.Delete(FullName);
        Changed();
    }

    /// <summary>
    /// Writes the file the way a program that keeps it open while saving does, shared with no
    /// other program, and has the watcher report the change while it is still open; disposing
    /// closes it.
    /// </summary>
    public IDisposable HoldOpen(string contents)
    {
        FileStream held = new(FullName, FileMode.Truncate, FileAccess.Write, FileShare.None);
        byte[] bytes = System.Text.Encoding.UTF8.GetBytes(contents);
        held.Write(bytes);
        held.Flush();
        Changed();

        return held;
    }

    /// <summary>
    /// Denies this process's user read access to the file, and has the watcher report the change;
    /// disposing grants it again.
    /// </summary>
    public IDisposable DenyRead()
    {
        FileInfo info = new(FullName);
        FileSystemAccessRule deny = new(WindowsIdentity.GetCurrent().User!, FileSystemRights.ReadData, AccessControlType.Deny);
        FileSecurity security = info.GetAccessControl();
        security.AddAccessRule(deny);
        info.SetAccessControl(security);
        Changed();

        return new Undo(() =>
        {
            security.RemoveAccessRule(deny);
            info.SetAccessControl(security);
        });
    }

    /// <summary>Has the watcher report a change of the file, as the operating system would.</summary>
    public void Changed() => Interlocked.Exchange(ref _watch, new CancellationTokenSource()).Cancel();

    private string FullName => System.IO.Path.Combine(_directory, Name);

    private sealed class Undo(Action undo) : IDisposable
    {
        public void Dispose() => undo();
    }

    public IFileInfo GetFileInfo(string subpath) => _files.GetFileInfo(subpath);

    public IDirectoryContents GetDirectoryContents(string subpath) => _files.GetDirectoryContents(subpath);

    public IChangeToken Watch(string filter) => new CancellationChangeToken(_watch.Token);

    public void Dispose()
    {
        _files.Dispose();
        Directory.Delete(_directory, recursive: true);
    }
}
