using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using TameMyCerts.Acme.Domain.Configuration;

namespace TameMyCerts.Acme.Deployment;

/// <summary>
/// Creates the Diagnostic Log's directory outside the installation location and gives it an owner
/// and an access control list of its own (ADR 0030).
/// </summary>
/// <remarks>
/// <para>
/// Two things have to be true of this directory and neither is true by default. It cannot sit beside
/// the binaries, because the Application Pool Identity cannot write under Program Files, and an
/// ACME Server whose log has nowhere to go writes nothing and says nothing about it. And it cannot
/// inherit its permissions from the machine's program data, because what it holds is a narrative of
/// certificate issuance for an entire estate — every Identifier ordered, every Account that ordered
/// one — and the inherited defaults there let every authenticated user read it.
/// </para>
/// <para>
/// So the list is explicit and inheritance is switched off: administrators, the operating
/// system, and the Enrollment Identity. An operator who wants a log shipper to
/// collect these files grants that account read on this directory, which is a deliberate act with
/// a name attached; the alternative — loosening the directory until the shipper works — hands the
/// same narrative to everyone who happens to be logged on.
/// </para>
/// <para>
/// Preparing the directory converges on that list and never replaces it. It runs on every install
/// and upgrade, so it adds what is missing and leaves every explicit entry already there alone: the
/// operator's grant to a log shipper has to survive the next upgrade.
/// </para>
/// <para>
/// The list alone is not enough. Anyone may create a directory under the machine's program data, so
/// the directory, or one above it, can be there before the first installation, owned by whoever
/// made it; an owner may always change the list back. So the owner is converged too, and the two
/// directories above the default one are the product's own: owned the same way, with a list that is
/// replaced, not converged, so that nothing planted there survives. And the step runs
/// as the operating system, so a junction in place of any of these directories would have it
/// rewrite the list of wherever the junction points: it never goes through one. Each level is
/// opened as itself and stays open until the step ends, with the right to list it and without
/// sharing delete; Windows checks share modes only for a handle that holds data access, so that
/// refused sharing is what stops anyone renaming a level away and putting something else at its
/// name meanwhile. The list is read and written through the held handle. The owner is set by name,
/// because changing it needs a right the held handle does not ask for, and that is safe for the
/// same reason: with every level of the path held, the name can only lead to the directory already
/// open.
/// </para>
/// </remarks>
public static class DiagnosticLogDirectory
{
    /// <summary>
    /// What the Enrollment Identity gets: enough to create a file, write it, roll it and delete the
    /// oldest, and nothing that would let it change who else may read the directory.
    /// </summary>
    public const FileSystemRights EnrollmentIdentityRights = FileSystemRights.Modify | FileSystemRights.Synchronize;

    /// <summary>
    /// Creates the directory if it is absent, makes <paramref name="owner"/> its owner, and makes sure
    /// the required entries are on its list and inheritance is off, keeping any other explicit entry.
    /// When <paramref name="path"/> is the installer's default under <paramref name="programData"/>,
    /// the two directories above it are created or taken over too, and their lists replaced by one
    /// with administrators and the operating system and no other entry.
    /// </summary>
    /// <returns>
    /// <see langword="false"/> when Windows cannot resolve <paramref name="account"/>: nothing is
    /// created and no list or owner is changed then, and the output names the account. Also
    /// <see langword="false"/> when one of these directories is a junction, a symbolic link or another
    /// reparse point: no list or owner is changed then, and the output names it.
    /// </returns>
    public static bool Prepare(string path, string account, SecurityIdentifier owner, string programData, TextWriter output)
    {
        IReadOnlyList<string> levels = Levels(path, programData);
        SecurityIdentifier writer;

        try
        {
            // Resolved before anything is created or changed: a name that resolves to nobody found
            // only at the last level would leave the levels above it already taken over and the log's
            // own directory created with the list it inherited.
            writer = (SecurityIdentifier)new NTAccount(account).Translate(typeof(SecurityIdentifier));
        }
        catch (IdentityNotMappedException)
        {
            output.WriteLine(
                $"Windows cannot resolve the account {account}, so it cannot be granted write on the Diagnostic Log's " +
                $"directory {levels[^1]}. No directory was created, and no access control list or owner was changed. " +
                "Check the account's name and run the step again.");

            return false;
        }

        HeldLevels levelsHeld = new();

        try
        {
            // Every level is opened, top down, before any list changes: each one only once the one
            // above it is known to be a real directory, and each held open so that it cannot be
            // renamed away and replaced while the step runs.
            if (levelsHeld.Hold(levels, create: true) is { } reparsePoint)
            {
                output.WriteLine(ReparsePointRefusal(reparsePoint));

                return false;
            }

            IReadOnlyList<SafeFileHandle> held = levelsHeld.Handles;

            for (int index = 0; index < held.Count; index++)
            {
                // The list is read back rather than built anew: on the log's own directory, entries an
                // administrator added stay (a log shipper's); the two above it are replaced.
                DirectorySecurity security = DirectoryHandle.Read(held[index]);
                ConvergeLevel(security, index == held.Count - 1 ? writer : null);
                DirectoryHandle.WriteAccess(held[index], security);

                // Converged like the list: the right owner is left alone. Any other, whoever made the
                // directory before the installation did, could change the list back at any time.
                if (!owner.Equals(security.GetOwner(typeof(SecurityIdentifier))))
                {
                    DirectoryHandle.WriteOwner(levels[index], owner);
                }
            }
        }
        finally
        {
            levelsHeld.Dispose();
        }

        output.WriteLine(
            $"The Diagnostic Log's directory is {levels[^1]}. {owner.Translate(typeof(NTAccount))} owns it, {account} " +
            "may write in it, administrators and the operating system have full control, and nothing is inherited. " +
            "Entries added here by hand are kept. To let a log shipper collect these files, grant that account read " +
            "here rather than widening the directory.");

        return true;
    }

    /// <summary>
    /// Takes back the write entry <see cref="Prepare"/> gave the account, and only that: every other
    /// entry, an administrator's grant to a log shipper included, stays, as do the directory and the
    /// log files in it. Best effort: an account Windows cannot resolve, a list that cannot be changed,
    /// or a junction where <see cref="Prepare"/> made a directory, is reported and left, never thrown.
    /// </summary>
    /// <returns><see langword="true"/> when the account holds no write entry on the directory afterwards.</returns>
    public static bool Withdraw(string path, string account, string programData, TextWriter output)
    {
        IReadOnlyList<string> levels = Levels(path, programData);
        string directory = levels[^1];

        if (!Directory.Exists(directory))
        {
            output.WriteLine($"The Diagnostic Log's directory {directory} is not there, so there is no entry to withdraw.");

            return true;
        }

        HeldLevels levelsHeld = new();

        try
        {
            // Stryker disable once Boolean: not strictly equivalent; the directory was found above, so creating its levels does nothing, and only one removed between that check and this open would be created again, which no test can arrange
            if (levelsHeld.Hold(levels, create: false) is { } reparsePoint)
            {
                output.WriteLine(
                    $"Warning: could not withdraw the write access of {account} from {directory}: " +
                    ReparsePointRefusal(reparsePoint));

                return false;
            }

            SafeFileHandle held = levelsHeld.Handles[^1];
            DirectorySecurity security = DirectoryHandle.Read(held);
            security.RemoveAccessRuleSpecific(Rule(new NTAccount(account), EnrollmentIdentityRights));
            DirectoryHandle.WriteAccess(held, security);
        }
        catch (SystemException refused)
        {
            output.WriteLine(
                $"Warning: could not withdraw the write access of {account} from {directory}: " +
                $"{refused.Message} Its entry was left on the directory's list. Remove it by hand.");

            return false;
        }
        finally
        {
            levelsHeld.Dispose();
        }

        output.WriteLine(
            $"{account} may no longer write in {directory}. Every other entry on its list, and the log " +
            "files in it, were left as they were.");

        return true;
    }

    /// <summary>
    /// The directories the installer creates and converges, top down: the Diagnostic Log's own and,
    /// when that is the installer's default, the two above it, which are the product's and nobody
    /// else's. Above a directory the operator chose, the directories are the operator's.
    /// </summary>
    public static IReadOnlyList<string> Levels(string path, string programData)
    {
        string directory = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        string product = Path.Combine(Path.GetFullPath(programData), DeploymentSettings.ProductDirectoryName);
        string server = Path.Combine(product, DeploymentSettings.ServerDirectoryName);

        return string.Equals(directory, Path.Combine(server, DeploymentSettings.LogDirectoryName), StringComparison.OrdinalIgnoreCase)
            ? [product, server, directory]
            : [directory];
    }

    /// <summary>
    /// Switches inheritance off and adds the required entries to <paramref name="security" />, which
    /// merges with an entry for the same account already there and touches no other; or, with no
    /// <paramref name="account"/>, the list of a directory above the Diagnostic Log's, which is
    /// replaced rather than converged: administrators and the operating system, and no one else.
    /// </summary>
    private static void ConvergeLevel(DirectorySecurity security, IdentityReference? account)
    {
        // Explicit, and with what would have been inherited neither copied nor kept: preserving it
        // would leave the estate-wide read the inherited defaults grant exactly where it was.
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

        if (account is null)
        {
            // Nobody has a reason to be granted anything on the product's own directories, and an
            // entry planted there before the installation would let its holder rename the log's
            // directory away. So every explicit entry goes, whoever added it.
            // Stryker disable once Boolean: the protection set above dropped every inherited entry from the list, so there is none to include
            foreach (FileSystemAccessRule planted in security.GetAccessRules(
                includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier)))
            {
                security.RemoveAccessRuleSpecific(planted);
            }
        }
        else
        {
            security.AddAccessRule(Rule(account, EnrollmentIdentityRights));
        }

        security.AddAccessRule(Rule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl));
        security.AddAccessRule(Rule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl));
    }

    private static string ReparsePointRefusal(string level) =>
        $"{level} is a junction, a symbolic link or another reparse point. The Diagnostic Log's directory is never " +
        "set up through one, because the access control list would be written on whatever it points to. Remove " +
        "it and run the step again, or choose another directory.";

    /// <summary>An entry allowing <paramref name="rights"/> on the directory and everything in it.</summary>
    private static FileSystemAccessRule Rule(IdentityReference identity, FileSystemRights rights) =>
        new(
            identity,
            rights,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow);

    /// <summary>
    /// The levels of the path, held open top down for as long as the step runs: the junction and
    /// renaming protection both <see cref="Prepare"/> and <see cref="Withdraw"/> rely on (ADR 0030).
    /// </summary>
    private sealed class HeldLevels : IDisposable
    {
        private readonly List<SafeFileHandle> _handles = [];

        /// <summary>The handles opened so far, top down.</summary>
        public IReadOnlyList<SafeFileHandle> Handles => _handles;

        /// <summary>
        /// Opens each level in turn, creating it first when <paramref name="create"/> is set, and stops
        /// at the first one that is a reparse point. Every handle opened, that one included, stays held
        /// until <see cref="Dispose"/>, even when opening a later level throws.
        /// </summary>
        /// <returns>The level that is a reparse point, or <see langword="null"/> when none is.</returns>
        public string? Hold(IReadOnlyList<string> levels, bool create)
        {
            foreach (string level in levels)
            {
                if (create)
                {
                    Directory.CreateDirectory(level);
                }

                SafeFileHandle handle = DirectoryHandle.Open(level);
                _handles.Add(handle);

                if (DirectoryHandle.IsReparsePoint(handle))
                {
                    return level;
                }
            }

            return null;
        }

        /// <summary>Closes every handle held, in the order they were opened.</summary>
        public void Dispose() => _handles.ForEach(handle => handle.Dispose());
    }
}
