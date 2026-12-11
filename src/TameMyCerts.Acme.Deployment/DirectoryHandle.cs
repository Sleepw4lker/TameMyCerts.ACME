using System.ComponentModel;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace TameMyCerts.Acme.Deployment;

/// <summary>
/// A directory opened as itself, never as what a junction or symbolic link in its place points to,
/// and its access list read and written through that handle rather than by name.
/// </summary>
/// <remarks>
/// Setting security by name follows a reparse point, so a step running as the operating system
/// would rewrite the list of wherever a planted junction leads. Through a handle opened with
/// <c>FILE_FLAG_OPEN_REPARSE_POINT</c> there is no name left to swap between the check and the act.
/// The handle shares read and write but not delete, so while it is open nobody can rename the
/// directory away or put something else under its name. Windows applies share modes only to handles
/// that hold data access, and a handle with attribute and security rights alone takes part in no
/// share check; so <see cref="Open(string)"/> asks to list the directory as well, which is what makes
/// the refused delete sharing stop a rename. The owner alone is set by name
/// (<see cref="WriteOwner(string, SecurityIdentifier)"/>), and only while the caller holds every
/// level of the path open this way, so the name can only lead to the directory already held.
/// </remarks>
[ExcludeFromCodeCoverage(Justification = "Adapter: contains no logic, and is excluded by ADR 0010.")]
internal static partial class DirectoryHandle
{
    private const uint FileListDirectory = 0x0001;
    private const uint FileReadAttributes = 0x0080;
    private const uint ReadControl = 0x0002_0000;
    private const uint WriteDac = 0x0004_0000;
    private const uint WriteOwnerRight = 0x0008_0000;
    private const uint FileShareRead = 0x1;
    private const uint FileShareWrite = 0x2;
    private const uint OpenExisting = 3;
    private const uint FileFlagBackupSemantics = 0x0200_0000;
    private const uint FileFlagOpenReparsePoint = 0x0020_0000;

    /// <summary>
    /// Opens the directory to list it, to read its attributes, and to read and change its access list.
    /// Listing is the data access that makes the handle's share mode count: while it is open, the
    /// directory cannot be renamed.
    /// </summary>
    public static SafeFileHandle Open(string path) => Open(path, FileListDirectory | FileReadAttributes | ReadControl | WriteDac);

    /// <summary>Whether what is at the name is a junction, a symbolic link or another reparse point.</summary>
    public static bool IsReparsePoint(SafeFileHandle handle) =>
        File.GetAttributes(handle).HasFlag(FileAttributes.ReparsePoint);

    /// <summary>The directory's owner and access list.</summary>
    public static DirectorySecurity Read(SafeFileHandle handle)
    {
        HandleSecurity read = new(handle, AccessControlSections.Owner | AccessControlSections.Access);
        DirectorySecurity security = new();
        security.SetSecurityDescriptorBinaryForm(read.GetSecurityDescriptorBinaryForm());

        return security;
    }

    /// <summary>Writes the access list, protection included, and nothing else.</summary>
    public static void WriteAccess(SafeFileHandle handle, DirectorySecurity security)
    {
        HandleSecurity written = new();
        written.SetSecurityDescriptorBinaryForm(security.GetSecurityDescriptorBinaryForm(), AccessControlSections.Access);
        written.Persist(handle, AccessControlSections.Access);
    }

    /// <summary>
    /// Makes <paramref name="owner"/> the owner. The name is opened again, without following a
    /// reparse point, because changing an owner needs a right the first handle does not ask for; the
    /// caller still holds that handle, and every level above it, without sharing delete, so the name
    /// cannot have been given to anything else meanwhile.
    /// </summary>
    public static void WriteOwner(string path, SecurityIdentifier owner)
    {
        using SafeFileHandle handle = Open(path, ReadControl | WriteOwnerRight);
        HandleSecurity written = new();
        written.SetOwner(owner);
        written.Persist(handle, AccessControlSections.Owner);
    }

    private static SafeFileHandle Open(string path, uint access)
    {
        SafeFileHandle handle = CreateFile(
            path,
            access,
            FileShareRead | FileShareWrite,
            0,
            OpenExisting,
            FileFlagBackupSemantics | FileFlagOpenReparsePoint,
            0);

        if (handle.IsInvalid)
        {
            int error = Marshal.GetLastPInvokeError();
            handle.Dispose();

            throw new Win32Exception(error, $"Could not open {path}: {new Win32Exception(error).Message}");
        }

        return handle;
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("kernel32.dll", EntryPoint = "CreateFileW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial SafeFileHandle CreateFile(
        string fileName,
        uint desiredAccess,
        uint shareMode,
        nint securityAttributes,
        uint creationDisposition,
        uint flagsAndAttributes,
        nint templateFile);

    /// <summary>The handle-based reading and writing <see cref="NativeObjectSecurity"/> keeps to its subclasses.</summary>
    private sealed class HandleSecurity : NativeObjectSecurity
    {
        public HandleSecurity()
            : base(isContainer: true, ResourceType.FileObject)
        {
        }

        public HandleSecurity(SafeHandle handle, AccessControlSections sections)
            : base(isContainer: true, ResourceType.FileObject, handle, sections)
        {
        }

        public override Type AccessRightType => typeof(FileSystemRights);

        public override Type AccessRuleType => typeof(FileSystemAccessRule);

        public override Type AuditRuleType => typeof(FileSystemAuditRule);

        public new void Persist(SafeHandle handle, AccessControlSections sections) => base.Persist(handle, sections);

        public override AccessRule AccessRuleFactory(
            IdentityReference identityReference,
            int accessMask,
            bool isInherited,
            InheritanceFlags inheritanceFlags,
            PropagationFlags propagationFlags,
            AccessControlType type) =>
            new FileSystemAccessRule(identityReference, (FileSystemRights)accessMask, inheritanceFlags, propagationFlags, type);

        public override AuditRule AuditRuleFactory(
            IdentityReference identityReference,
            int accessMask,
            bool isInherited,
            InheritanceFlags inheritanceFlags,
            PropagationFlags propagationFlags,
            AuditFlags flags) =>
            new FileSystemAuditRule(identityReference, (FileSystemRights)accessMask, inheritanceFlags, propagationFlags, flags);
    }
}
