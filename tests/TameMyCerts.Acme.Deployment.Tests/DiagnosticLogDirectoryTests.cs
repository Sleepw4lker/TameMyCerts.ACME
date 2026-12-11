using System.Security.AccessControl;
using System.Security.Principal;

namespace TameMyCerts.Acme.Deployment.Tests;

/// <summary>
/// The Diagnostic Log's directory (ADR 0030): created outside the installation location, with an
/// access control list of its own rather than the one it would inherit.
/// </summary>
/// <remarks>
/// These tests set a real list on a real directory and read it back, because the thing worth proving
/// is what Windows ends up enforcing. The account granted write is the one running the test, which
/// is also what keeps the directory removable afterwards.
/// </remarks>
public sealed class DiagnosticLogDirectoryTests : IDisposable
{
    private static readonly string s_currentAccount = WindowsIdentity.GetCurrent().Name;

    // Where these tests' directories are not: none of them is the installer's default unless a test
    // says so by passing a program data directory of its own.
    private static readonly string s_programData = Path.Combine(Path.GetTempPath(), "not-the-program-data");

    // The owner the step converges on. The installer's is Administrators, which an unelevated test
    // process cannot make anyone the owner; the running account owns what it creates, so here it is
    // the owner every run finds already in place. The owner tests below ask for Administrators.
    private static readonly SecurityIdentifier s_currentUser = WindowsIdentity.GetCurrent().User!;

    private readonly StringWriter _output = new();

    public void Dispose() => _output.Dispose();

    [Fact]
    public void Creates_the_directory_when_it_is_not_there()
    {
        using TemporaryDirectory parent = new();
        string path = Path.Combine(parent.Path, "logs");

        Prepare(path);

        Assert.True(Directory.Exists(path));
        Assert.Equal(
            $"The Diagnostic Log's directory is {path}. {s_currentAccount} owns it, {s_currentAccount} may write in it, " +
            "administrators and the operating system have full control, and nothing is inherited. Entries added here by " +
            "hand are kept. To let a log shipper collect these files, grant that account read here rather than widening " +
            "the directory." +
            Environment.NewLine,
            _output.ToString());
    }

    [Fact]
    public void Creates_every_directory_on_the_way_to_it()
    {
        // The default is three levels under the machine's program data, and a first install has
        // none of them.
        using TemporaryDirectory parent = new();
        string path = Path.Combine(parent.Path, "TameMyCerts", "ACME-Server", "logs");

        Prepare(path);

        Assert.True(Directory.Exists(path));
    }

    [Fact]
    public void Leaves_a_directory_that_is_already_there_in_place_and_sets_the_list_again()
    {
        // An upgrade, and an administrator repairing a deployment. Neither may lose the log files.
        using TemporaryDirectory parent = new();
        string path = Path.Combine(parent.Path, "logs");
        Directory.CreateDirectory(path);
        File.WriteAllText(Path.Combine(path, "acme-1234.log"), "kept");

        Prepare(path);
        Prepare(path);

        Assert.Equal("kept", File.ReadAllText(Path.Combine(path, "acme-1234.log")));
    }

    [Fact]
    public void A_read_grant_an_administrator_added_survives_the_next_run()
    {
        // The documented way to let a log shipper collect the files. Every install and upgrade
        // prepares the directory again, and the grant must still be there afterwards.
        using TemporaryDirectory parent = new();
        string path = Path.Combine(parent.Path, "logs");
        SecurityIdentifier shipper = new(WellKnownSidType.BuiltinUsersSid, null);
        Prepare(path);
        DirectoryInfo directory = new(path);
        DirectorySecurity security = directory.GetAccessControl();
        security.AddAccessRule(new FileSystemAccessRule(
            shipper,
            FileSystemRights.ReadAndExecute,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        directory.SetAccessControl(security);

        Prepare(path);
        FileSystemAccessRule kept = RuleFor(path, shipper.Value);

        Assert.Equal(FileSystemRights.ReadAndExecute, kept.FileSystemRights & FileSystemRights.ReadAndExecute);
        Assert.True(new DirectoryInfo(path).GetAccessControl().AreAccessRulesProtected);
        Assert.Equal(FileSystemRights.Modify, RuleFor(path, CurrentSid()).FileSystemRights & FileSystemRights.Modify);
    }

    [Fact]
    public void A_required_entry_an_administrator_removed_is_put_back()
    {
        using TemporaryDirectory parent = new();
        string path = Path.Combine(parent.Path, "logs");
        Prepare(path);
        DirectoryInfo directory = new(path);
        DirectorySecurity security = directory.GetAccessControl();
        security.RemoveAccessRuleAll(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            FileSystemRights.FullControl,
            AccessControlType.Allow));
        directory.SetAccessControl(security);

        Prepare(path);

        Assert.Equal(
            FileSystemRights.FullControl,
            RuleFor(path, new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null).Value).FileSystemRights &
            FileSystemRights.FullControl);
    }

    [Fact]
    public void The_list_is_explicit_and_inherits_nothing()
    {
        // The whole point. What this directory would inherit from the machine's program data lets
        // every authenticated user read it, and what it holds is the issuance narrative of an
        // entire estate.
        using TemporaryDirectory parent = new();
        string path = Path.Combine(parent.Path, "logs");

        Prepare(path);
        AuthorizationRuleCollection rules = RulesOf(path);

        Assert.True(new DirectoryInfo(path).GetAccessControl().AreAccessRulesProtected);
        Assert.All(rules.Cast<FileSystemAccessRule>(), rule => Assert.False(rule.IsInherited));
    }

    [Fact]
    public void Administrators_and_the_operating_system_have_full_control()
    {
        using TemporaryDirectory parent = new();
        string path = Path.Combine(parent.Path, "logs");

        Prepare(path);

        foreach (WellKnownSidType sid in (WellKnownSidType[])
            [WellKnownSidType.BuiltinAdministratorsSid, WellKnownSidType.LocalSystemSid])
        {
            FileSystemAccessRule rule = RuleFor(path, new SecurityIdentifier(sid, null).Value);

            Assert.Equal(AccessControlType.Allow, rule.AccessControlType);
            Assert.Equal(FileSystemRights.FullControl, rule.FileSystemRights & FileSystemRights.FullControl);

            // On the log files as well: with nothing inherited from above, an entry that stopped at
            // the directory would leave the files without one for administrators or the system.
            Assert.Equal(InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, rule.InheritanceFlags);
            Assert.Equal(PropagationFlags.None, rule.PropagationFlags);
        }
    }

    [Fact]
    public void The_service_identity_may_write_its_log_and_nothing_more()
    {
        // Enough to create a file, write it, roll it and delete the oldest. Not enough to change
        // who else may read the directory, which is the one thing the list exists to decide.
        using TemporaryDirectory parent = new();
        string path = Path.Combine(parent.Path, "logs");

        Prepare(path);
        FileSystemAccessRule rule = RuleFor(path, CurrentSid());

        Assert.Equal(AccessControlType.Allow, rule.AccessControlType);
        Assert.Equal(FileSystemRights.Modify, rule.FileSystemRights & FileSystemRights.Modify);
        Assert.Equal(default, rule.FileSystemRights & FileSystemRights.ChangePermissions);
        Assert.Equal(default, rule.FileSystemRights & FileSystemRights.TakeOwnership);
    }

    [Fact]
    public void Nothing_else_is_on_the_list_at_all()
    {
        // Not Users, not Authenticated Users, not Everyone: three entries, and they are named above.
        using TemporaryDirectory parent = new();
        string path = Path.Combine(parent.Path, "logs");

        Prepare(path);

        HashSet<string> allowed =
        [
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null).Value,
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null).Value,
            CurrentSid(),
        ];

        Assert.Equal(
            allowed,
            RulesOf(path).Cast<FileSystemAccessRule>().Select(rule => rule.IdentityReference.Value).ToHashSet());
    }

    [Fact]
    public void The_list_applies_to_the_log_files_in_it_and_not_only_to_the_directory()
    {
        // A list that stopped at the directory would leave the files it contains inheriting nothing,
        // which on Windows means the service identity cannot reopen the file it wrote yesterday.
        using TemporaryDirectory parent = new();
        string path = Path.Combine(parent.Path, "logs");

        Prepare(path);
        FileSystemAccessRule rule = RuleFor(path, CurrentSid());

        Assert.Equal(InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, rule.InheritanceFlags);
        Assert.Equal(PropagationFlags.None, rule.PropagationFlags);
    }

    [Fact]
    public void An_account_Windows_cannot_resolve_fails_the_step_rather_than_leaving_the_directory_open()
    {
        // The installer's default, so that the two levels above the log's own directory are the step's
        // too: none of the three may be created before the account is known to resolve.
        using TemporaryDirectory programData = new();
        string product = Path.Combine(programData.Path, "TameMyCerts");
        string server = Path.Combine(product, "ACME-Server");
        string path = Path.Combine(server, "logs");
        string account = @"CONTOSO\no-such-account-" + Guid.NewGuid().ToString("N");

        Assert.False(DiagnosticLogDirectory.Prepare(path, account, s_currentUser, programData.Path, _output));

        Assert.Equal(
            $"Windows cannot resolve the account {account}, so it cannot be granted write on the Diagnostic Log's " +
            $"directory {path}. No directory was created, and no access control list or owner was changed. " +
            "Check the account's name and run the step again." +
            Environment.NewLine,
            _output.ToString());
        Assert.False(Directory.Exists(path));
        Assert.False(Directory.Exists(server));
        Assert.False(Directory.Exists(product));
    }

    [Fact]
    public void Withdrawing_takes_back_the_write_entry_of_the_account_and_no_other()
    {
        // What an uninstall does: the entry the installation gave goes, and the list stays explicit
        // and closed to everyone else.
        using TemporaryDirectory parent = new();
        string path = Path.Combine(parent.Path, "logs");
        Prepare(path);

        Assert.True(DiagnosticLogDirectory.Withdraw(path, s_currentAccount, s_programData, _output));

        Assert.DoesNotContain(
            RulesOf(path).Cast<FileSystemAccessRule>(),
            rule => rule.IdentityReference.Value == CurrentSid());
        Assert.Equal(
            FileSystemRights.FullControl,
            RuleFor(path, new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null).Value).FileSystemRights
            & FileSystemRights.FullControl);
        Assert.True(new DirectoryInfo(path).GetAccessControl().AreAccessRulesProtected);
        Assert.EndsWith(
            $"{s_currentAccount} may no longer write in {path}. Every other entry on its list, and the log files in it, " +
            "were left as they were." + Environment.NewLine,
            _output.ToString());
    }

    [Fact]
    public void Withdrawing_keeps_the_entries_an_administrator_added_and_the_log_files()
    {
        using TemporaryDirectory parent = new();
        string path = Path.Combine(parent.Path, "logs");
        SecurityIdentifier shipper = new(WellKnownSidType.BuiltinUsersSid, null);
        Prepare(path);
        File.WriteAllText(Path.Combine(path, "acme-1234.log"), "kept");
        DirectoryInfo directory = new(path);
        DirectorySecurity security = directory.GetAccessControl();
        security.AddAccessRule(new FileSystemAccessRule(
            shipper,
            FileSystemRights.ReadAndExecute,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        directory.SetAccessControl(security);

        DiagnosticLogDirectory.Withdraw(path, s_currentAccount, s_programData, _output);

        Assert.Equal(
            FileSystemRights.ReadAndExecute,
            RuleFor(path, shipper.Value).FileSystemRights & FileSystemRights.ReadAndExecute);
        Assert.Equal("kept", File.ReadAllText(Path.Combine(path, "acme-1234.log")));
    }

    [Fact]
    public void Withdrawing_from_a_directory_that_is_not_there_has_nothing_to_do()
    {
        using TemporaryDirectory parent = new();
        string path = Path.Combine(parent.Path, "gone");

        Assert.True(DiagnosticLogDirectory.Withdraw(path, s_currentAccount, s_programData, _output));

        Assert.False(Directory.Exists(path));
        Assert.Contains("is not there", _output.ToString());
    }

    [Fact]
    public void An_account_Windows_cannot_resolve_is_a_warning_that_names_it_and_leaves_the_list_as_it_was()
    {
        using TemporaryDirectory parent = new();
        string path = Path.Combine(parent.Path, "logs");
        string gone = @"CONTOSO\no-such-account-" + Guid.NewGuid().ToString("N");
        Prepare(path);

        Assert.False(DiagnosticLogDirectory.Withdraw(path, gone, s_programData, _output));

        string said = _output.ToString().Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries)[^1];
        Assert.StartsWith($"Warning: could not withdraw the write access of {gone} from {path}: ", said);
        Assert.EndsWith(" Its entry was left on the directory's list. Remove it by hand.", said);
        Assert.Equal(FileSystemRights.Modify, RuleFor(path, CurrentSid()).FileSystemRights & FileSystemRights.Modify);
    }

    [Fact]
    public void A_directory_someone_else_owns_is_given_to_the_owner_the_step_names()
    {
        // Anyone may create the directory under the machine's program data before the installation
        // does, and its owner could change the list back at any time. The installer names
        // Administrators. Only an elevated process can make them the owner, so an unelevated run
        // proves the step asks Windows to and is refused, which fails the step rather than leaving a
        // directory whose owner was not converged.
        using TemporaryDirectory parent = new();
        string path = Path.Combine(parent.Path, "logs");
        Directory.CreateDirectory(path);
        SecurityIdentifier administrators = new(WellKnownSidType.BuiltinAdministratorsSid, null);

        if (new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))
        {
            Assert.True(DiagnosticLogDirectory.Prepare(path, s_currentAccount, administrators, s_programData, _output));
            Assert.Equal(administrators, new DirectoryInfo(path).GetAccessControl().GetOwner(typeof(SecurityIdentifier)));
        }
        else
        {
            Assert.ThrowsAny<SystemException>(() =>
                DiagnosticLogDirectory.Prepare(path, s_currentAccount, administrators, s_programData, _output));
            Assert.Equal(string.Empty, _output.ToString());
        }
    }

    [Fact]
    public void An_owner_already_in_place_is_left_as_it_is()
    {
        using TemporaryDirectory parent = new();
        string path = Path.Combine(parent.Path, "logs");

        Assert.True(Prepare(path));
        Assert.True(Prepare(path));

        Assert.Equal(s_currentUser, new DirectoryInfo(path).GetAccessControl().GetOwner(typeof(SecurityIdentifier)));
    }

    [Fact]
    public void A_junction_in_place_of_the_directory_is_refused_and_what_it_points_to_is_left_alone()
    {
        // The step runs as the operating system. Followed, the junction would have it rewrite the
        // list of wherever it points: inheritance stripped, the Enrollment Identity given Modify.
        using TemporaryDirectory parent = new();
        using TemporaryDirectory elsewhere = new();
        string path = Path.Combine(parent.Path, "logs");
        Junction.CreateOrSkip(path, elsewhere.Path);

        Assert.False(Prepare(path));

        Assert.Equal(
            $"{path} is a junction, a symbolic link or another reparse point. The Diagnostic Log's directory is never " +
            "set up through one, because the access control list would be written on whatever it points to. Remove " +
            "it and run the step again, or choose another directory." + Environment.NewLine,
            _output.ToString());
        Assert.False(new DirectoryInfo(elsewhere.Path).GetAccessControl().AreAccessRulesProtected);
        Assert.DoesNotContain(
            RulesOf(elsewhere.Path).Cast<FileSystemAccessRule>(),
            rule => !rule.IsInherited);
    }

    [Fact]
    public void A_junction_in_place_of_a_directory_above_the_default_one_is_refused_before_anything_is_made_through_it()
    {
        // Whoever owns a directory above the log's can rename the real one away and put a junction
        // in its place before the next upgrade.
        using TemporaryDirectory programData = new();
        using TemporaryDirectory elsewhere = new();
        Junction.CreateOrSkip(Path.Combine(programData.Path, "TameMyCerts"), elsewhere.Path);
        string path = Path.Combine(programData.Path, "TameMyCerts", "ACME-Server", "logs");

        Assert.False(DiagnosticLogDirectory.Prepare(path, s_currentAccount, s_currentUser, programData.Path, _output));

        Assert.StartsWith(
            $"{Path.Combine(programData.Path, "TameMyCerts")} is a junction, a symbolic link or another reparse point.",
            _output.ToString());
        Assert.Empty(Directory.EnumerateFileSystemEntries(elsewhere.Path));
        Assert.False(new DirectoryInfo(elsewhere.Path).GetAccessControl().AreAccessRulesProtected);
    }

    [Fact]
    public void An_entry_planted_on_a_directory_above_the_default_one_is_removed_and_one_on_the_log_directory_kept()
    {
        // Whoever created these before the installation could have granted themselves anything on
        // them. Above the log's directory nobody has a reason to hold an entry, so the list is
        // replaced; on the log's directory an extra entry is how a log shipper is let in, so it stays.
        using TemporaryDirectory programData = new();
        string product = Path.Combine(programData.Path, "TameMyCerts");
        string server = Path.Combine(product, "ACME-Server");
        string path = Path.Combine(server, "logs");
        SecurityIdentifier planted = new(WellKnownSidType.BuiltinUsersSid, null);

        foreach (string directory in (string[])[product, server, path])
        {
            DirectoryInfo created = Directory.CreateDirectory(directory);
            DirectorySecurity security = created.GetAccessControl();
            security.AddAccessRule(new FileSystemAccessRule(
                planted,
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            created.SetAccessControl(security);
        }

        Assert.True(DiagnosticLogDirectory.Prepare(path, s_currentAccount, s_currentUser, programData.Path, _output));

        HashSet<string> above =
        [
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null).Value,
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null).Value,
        ];

        foreach (string directory in (string[])[product, server])
        {
            Assert.True(new DirectoryInfo(directory).GetAccessControl().AreAccessRulesProtected);
            Assert.Equal(
                above,
                RulesOf(directory).Cast<FileSystemAccessRule>().Select(rule => rule.IdentityReference.Value).ToHashSet());
        }

        HashSet<string> logs = [.. above, CurrentSid(), planted.Value];
        Assert.Equal(
            logs,
            RulesOf(path).Cast<FileSystemAccessRule>().Select(rule => rule.IdentityReference.Value).ToHashSet());
        Assert.Equal(FileSystemRights.Modify, RuleFor(path, CurrentSid()).FileSystemRights & FileSystemRights.Modify);
    }

    [Fact]
    public void The_two_directories_above_the_default_one_are_the_products_own()
    {
        // Created or taken over like the log's own, but with nobody besides administrators and the
        // operating system on them: no one else has a reason to change anything there.
        using TemporaryDirectory programData = new();
        string path = Path.Combine(programData.Path, "TameMyCerts", "ACME-Server", "logs");

        Assert.True(DiagnosticLogDirectory.Prepare(path, s_currentAccount, s_currentUser, programData.Path, _output));

        HashSet<string> allowed =
        [
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null).Value,
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null).Value,
        ];

        foreach (string above in (string[])
            [Path.Combine(programData.Path, "TameMyCerts"), Path.Combine(programData.Path, "TameMyCerts", "ACME-Server")])
        {
            DirectorySecurity security = new DirectoryInfo(above).GetAccessControl();

            Assert.True(security.AreAccessRulesProtected);
            Assert.Equal(s_currentUser, security.GetOwner(typeof(SecurityIdentifier)));
            Assert.All(
                RulesOf(above).Cast<FileSystemAccessRule>(),
                rule => Assert.Equal(FileSystemRights.FullControl, rule.FileSystemRights & FileSystemRights.FullControl));
            Assert.Equal(
                allowed,
                RulesOf(above).Cast<FileSystemAccessRule>().Select(rule => rule.IdentityReference.Value).ToHashSet());
        }

        Assert.Equal(FileSystemRights.Modify, RuleFor(path, CurrentSid()).FileSystemRights & FileSystemRights.Modify);
    }

    [Theory]
    [InlineData(@"TameMyCerts\ACME-Server\logs", 3)]
    [InlineData(@"TameMyCerts\ACME-Server\logs\", 3)]
    [InlineData(@"tamemycerts\acme-server\LOGS", 3)]
    [InlineData(@"TameMyCerts\ACME-Server\other", 1)]
    [InlineData(@"TameMyCerts\logs", 1)]
    public void Only_the_default_directory_brings_the_two_above_it_along(string relative, int count)
    {
        // Above a directory the operator chose, the directories are the operator's.
        string programData = Path.Combine(Path.GetTempPath(), "program-data");

        IReadOnlyList<string> levels = DiagnosticLogDirectory.Levels(Path.Combine(programData, relative), programData);

        Assert.Equal(count, levels.Count);
        Assert.Equal(Path.TrimEndingDirectorySeparator(Path.Combine(programData, relative)), levels[^1]);
    }

    [Fact]
    public void Withdrawing_through_a_junction_is_a_warning_and_changes_nothing()
    {
        using TemporaryDirectory parent = new();
        using TemporaryDirectory elsewhere = new();
        string path = Path.Combine(parent.Path, "logs");
        Junction.CreateOrSkip(path, elsewhere.Path);

        Assert.False(DiagnosticLogDirectory.Withdraw(path, s_currentAccount, s_programData, _output));

        Assert.StartsWith(
            $"Warning: could not withdraw the write access of {s_currentAccount} from {path}: {path} is a junction",
            _output.ToString());
    }

    [Fact]
    public void Every_level_can_be_renamed_again_once_preparing_returns()
    {
        // Each level is held open while the step runs, so that it cannot be renamed; a handle that
        // outlived the step would keep the product's own directories pinned until the process ended.
        using TemporaryDirectory programData = new();
        string path = Path.Combine(programData.Path, "TameMyCerts", "ACME-Server", "logs");

        IReadOnlyList<string> levels = DiagnosticLogDirectory.Levels(path, programData.Path);

        Assert.True(DiagnosticLogDirectory.Prepare(path, s_currentAccount, s_currentUser, programData.Path, _output));

        GiveFullControl(levels);
        AssertEveryLevelCanBeRenamed(levels);
    }

    [Fact]
    public void Every_level_can_be_renamed_again_once_withdrawing_returns()
    {
        using TemporaryDirectory programData = new();
        string path = Path.Combine(programData.Path, "TameMyCerts", "ACME-Server", "logs");
        IReadOnlyList<string> levels = DiagnosticLogDirectory.Levels(path, programData.Path);
        Assert.True(DiagnosticLogDirectory.Prepare(path, s_currentAccount, s_currentUser, programData.Path, _output));
        GiveFullControl(levels);

        Assert.True(DiagnosticLogDirectory.Withdraw(path, s_currentAccount, programData.Path, _output));

        AssertEveryLevelCanBeRenamed(levels);
    }

    private bool Prepare(string path) => DiagnosticLogDirectory.Prepare(path, s_currentAccount, s_currentUser, s_programData, _output);

    /// <summary>
    /// The levels above the log's own grant the running account nothing, and an unelevated test can
    /// neither open nor rename them; as their owner, it may give itself full control.
    /// </summary>
    private static void GiveFullControl(IReadOnlyList<string> levels)
    {
        foreach (string level in levels)
        {
            DirectoryInfo directory = new(level);
            DirectorySecurity security = directory.GetAccessControl();
            security.AddAccessRule(new FileSystemAccessRule(
                s_currentUser,
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            directory.SetAccessControl(security);
        }
    }

    /// <summary>Renames each level and back, which a handle still open on it would refuse.</summary>
    private static void AssertEveryLevelCanBeRenamed(IReadOnlyList<string> levels)
    {
        foreach (string level in levels)
        {
            Directory.Move(level, level + "-renamed");
            Directory.Move(level + "-renamed", level);
        }

        Assert.True(Directory.Exists(levels[^1]));
    }

    private static string CurrentSid() => WindowsIdentity.GetCurrent().User!.Value;

    private static AuthorizationRuleCollection RulesOf(string path) =>
        new DirectoryInfo(path).GetAccessControl().GetAccessRules(true, true, typeof(SecurityIdentifier));

    private static FileSystemAccessRule RuleFor(string path, string sid) =>
        Assert.Single(RulesOf(path).Cast<FileSystemAccessRule>(), rule => rule.IdentityReference.Value == sid);
}
