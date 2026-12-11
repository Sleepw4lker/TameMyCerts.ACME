namespace TameMyCerts.Acme.Installer.CustomActions.Tests;

/// <summary>
/// The audit channel's files live in a folder per product version, so that an upgrade never
/// overwrites a resource library the Event Log service holds (issue 1794): earlier versions' folders
/// are removed once this version is registered, a held one is left for the next run, and a rollback
/// registers the earlier folder again.
/// </summary>
public sealed class AuditChannelFoldersTests
{
    private const string Root = @"C:\Program Files\TameMyCerts\ACME-Server\AuditChannel";
    private const string Current = Root + @"\1.0.0.512\";

    [Fact]
    public void Every_earlier_version_folder_is_removed_and_the_current_one_kept()
    {
        var host = new FakeHost();
        host.Folders.AddRange([Root + @"\1.0.0.500", Root + @"\1.0.0.512", Root + @"\0.9.0.3"]);

        IReadOnlyList<string> log = AuditChannelFolders.RemoveEarlierVersions(Current, host);

        Assert.Equal([Root + @"\1.0.0.500", Root + @"\0.9.0.3"], host.Deleted);
        Assert.Equal(
            [
                $@"Removed {Root}\1.0.0.500, which the registration no longer names.",
                $@"Removed {Root}\0.9.0.3, which the registration no longer names.",
            ],
            log);
        Assert.Equal([Root], host.Listed);
    }

    [Fact]
    public void The_current_folder_is_recognised_whatever_its_case_and_without_a_trailing_backslash()
    {
        var host = new FakeHost();
        host.Folders.Add(Root + @"\1.0.0.512");

        IReadOnlyList<string> log = AuditChannelFolders.RemoveEarlierVersions(Root.ToUpperInvariant() + @"\1.0.0.512", host);

        Assert.Empty(host.Deleted);
        Assert.Equal([$"No folder of an earlier version is in {Root.ToUpperInvariant()}."], log);
    }

    [Fact]
    public void A_folder_whose_name_is_not_a_version_is_not_the_package_s_to_delete()
    {
        var host = new FakeHost();
        host.Folders.AddRange([Root + @"\backup", Root + @"\1.0.0.500"]);

        AuditChannelFolders.RemoveEarlierVersions(Current, host);

        Assert.Equal([Root + @"\1.0.0.500"], host.Deleted);
    }

    [Fact]
    public void A_folder_whose_files_are_held_is_left_for_the_next_run_and_the_others_are_still_removed()
    {
        var host = new FakeHost();
        host.Folders.AddRange([Root + @"\1.0.0.400", Root + @"\1.0.0.500", Root + @"\1.0.0.501"]);
        host.Held[Root + @"\1.0.0.400"] = new UnauthorizedAccessException("Access to the path is denied. ");
        host.Held[Root + @"\1.0.0.500"] = new IOException("The process cannot access the file.");

        IReadOnlyList<string> log = AuditChannelFolders.RemoveEarlierVersions(Current, host);

        Assert.Equal([Root + @"\1.0.0.501"], host.Deleted);
        Assert.Equal(
            [
                $@"Left {Root}\1.0.0.400, whose files are still held (Access to the path is denied.); " +
                "the next installation or repair removes it.",
                $@"Left {Root}\1.0.0.500, whose files are still held (The process cannot access the file.); " +
                "the next installation or repair removes it.",
                $@"Removed {Root}\1.0.0.501, which the registration no longer names.",
            ],
            log);
    }

    [Fact]
    public void Any_other_failure_is_not_taken_for_a_held_folder()
    {
        var host = new FakeHost();
        host.Folders.Add(Root + @"\1.0.0.500");
        host.Held[Root + @"\1.0.0.500"] = new InvalidOperationException("unexpected");

        Assert.Throws<InvalidOperationException>(() => AuditChannelFolders.RemoveEarlierVersions(Current, host));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(@"\")]
    [InlineData("AuditChannel")]
    [InlineData(@"C:\")]
    public void No_folder_named_removes_nothing(string? current)
    {
        var host = new FakeHost();
        host.Folders.Add(Root + @"\1.0.0.500");

        IReadOnlyList<string> log = AuditChannelFolders.RemoveEarlierVersions(current!, host);

        Assert.Empty(host.Listed);
        Assert.Empty(host.Deleted);
        Assert.Equal([$"No version folder was named (\"{current}\"), so none was removed."], log);
    }

    [Fact]
    public void The_earlier_registration_is_restored_from_the_folder_it_named()
    {
        const string library = Root + @"\1.0.0.500\TameMyCerts.Acme.AuditChannel.dll";
        const string manifest = Root + @"\1.0.0.500\TameMyCerts.Acme.AuditChannel.man";
        var host = new FakeHost();
        host.Files.AddRange([library, manifest]);

        IReadOnlyList<string> log = AuditChannelFolders.RestoreRegistration(library, host);

        Assert.Equal([$"im \"{manifest}\" \"/rf:{library}\" \"/mf:{library}\""], host.Commands);
        Assert.Equal([$"Registered {manifest} again, with {library}."], log);
    }

    [Fact]
    public void A_value_read_raw_from_an_expandable_registry_string_is_unmarked_and_expanded()
    {
        // The Windows Installer's raw registry search marks a REG_EXPAND_SZ value with #%.
        string windows = Environment.GetEnvironmentVariable("SystemRoot")!;
        string library = windows + @"\TameMyCerts.Acme.AuditChannel.dll";
        var host = new FakeHost();
        host.Files.AddRange([library, windows + @"\TameMyCerts.Acme.AuditChannel.man"]);

        AuditChannelFolders.RestoreRegistration(@"#%%SystemRoot%\TameMyCerts.Acme.AuditChannel.dll", host);

        Assert.Equal([$"im \"{windows}\\TameMyCerts.Acme.AuditChannel.man\" \"/rf:{library}\" \"/mf:{library}\""], host.Commands);
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public void An_earlier_folder_that_is_no_longer_whole_is_not_registered(bool libraryThere, bool manifestThere)
    {
        const string library = Root + @"\1.0.0.500\TameMyCerts.Acme.AuditChannel.dll";
        const string manifest = Root + @"\1.0.0.500\TameMyCerts.Acme.AuditChannel.man";
        var host = new FakeHost();
        if (libraryThere)
        {
            host.Files.Add(library);
        }

        if (manifestThere)
        {
            host.Files.Add(manifest);
        }

        IReadOnlyList<string> log = AuditChannelFolders.RestoreRegistration(library, host);

        Assert.Empty(host.Commands);
        Assert.Equal([$"The earlier registration was not restored: {manifest} or {library} is no longer there."], log);
    }

    [Fact]
    public void A_registration_wevtutil_refuses_is_logged_and_the_rollback_goes_on()
    {
        const string library = Root + @"\1.0.0.500\TameMyCerts.Acme.AuditChannel.dll";
        var host = new FakeHost { Wevtutil = new WevtutilOutput(5, "Access is denied.\r\n") };
        host.Files.AddRange([library, Root + @"\1.0.0.500\TameMyCerts.Acme.AuditChannel.man"]);

        IReadOnlyList<string> log = AuditChannelFolders.RestoreRegistration(library, host);

        Assert.Equal(["The earlier registration was not restored: wevtutil ended with 5 (Access is denied.)."], log);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("#%")]
    public void No_earlier_registration_restores_nothing(string? library)
    {
        var host = new FakeHost();

        IReadOnlyList<string> log = AuditChannelFolders.RestoreRegistration(library!, host);

        Assert.Empty(host.Commands);
        Assert.Equal(["No earlier registration named a resource library, so none was restored."], log);
    }

    private sealed class FakeHost : IAuditChannelHost
    {
        public List<string> Folders { get; } = [];

        public List<string> Files { get; } = [];

        public Dictionary<string, Exception> Held { get; } = [];

        public List<string> Listed { get; } = [];

        public List<string> Deleted { get; } = [];

        public List<string> Commands { get; } = [];

        public WevtutilOutput Wevtutil { get; init; } = new(0, string.Empty);

        public IReadOnlyList<string> ListFolders(string parent)
        {
            Listed.Add(parent);
            return Folders;
        }

        public void DeleteFolder(string folder)
        {
            if (Held.TryGetValue(folder, out Exception? exception))
            {
                throw exception;
            }

            Deleted.Add(folder);
        }

        public bool FileExists(string path) => Files.Contains(path);

        public WevtutilOutput RunWevtutil(string arguments)
        {
            Commands.Add(arguments);
            return Wevtutil;
        }
    }
}
