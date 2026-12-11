using System.Security.Principal;

namespace TameMyCerts.Acme.Deployment.Tests;

/// <summary>
/// The verbs the installer invokes and an administrator can run again by hand, and the exit codes
/// the installer checks: a wrong command line is a different failure from a refused step.
/// </summary>
public sealed class DeploymentRunnerTests : IDisposable
{
    private readonly StringWriter _output = new();
    private readonly FakeDatabaseDeploymentTarget _database = new();
    private readonly TemporaryDirectory _programData = new();

    public void Dispose()
    {
        _output.Dispose();
        _programData.Dispose();
    }

    [Fact]
    public async Task Provisions_the_database_the_connection_string_names()
    {
        _database.Applied = [];

        Assert.Equal(DeploymentRunner.Succeeded, await RunAsync(
            "provision-database", "--connection-string", "Server=(local);Database=TameMyCertsAcme"));

        Assert.True(_database.WasMigrated);
    }

    [Fact]
    public async Task Reports_a_refused_downgrade_as_a_failure_the_installer_stops_on()
    {
        _database.Applied = ["29990101000000_FromTheFuture"];

        Assert.Equal(DeploymentRunner.Failed, await RunAsync(
            "provision-database", "--connection-string", "Server=(local);Database=TameMyCertsAcme"));
    }

    [Fact]
    public async Task Grants_the_named_account_data_access()
    {
        Assert.Equal(DeploymentRunner.Succeeded, await RunAsync(
            "grant-data-access",
            "--connection-string", "Server=(local);Database=TameMyCertsAcme",
            "--account", @"CONTOSO\ACME01$"));

        Assert.Equal([@"CONTOSO\ACME01$"], _database.Granted);
        Assert.False(_database.WasAskedWhereItRuns);
    }

    [Fact]
    public async Task Qualifies_this_computers_machine_account_with_the_domain_it_is_joined_to()
    {
        Assert.Equal(DeploymentRunner.Succeeded, await RunAsync(
            "grant-data-access",
            "--connection-string", "Server=(local);Database=TameMyCertsAcme",
            "--account", Environment.MachineName + "$"));

        Assert.Equal([$@"CONTOSO\{Environment.MachineName}$"], _database.Granted);
    }

    [Fact]
    public async Task Grants_the_virtual_account_instead_when_SQL_Server_runs_on_the_computer_the_tool_runs_on()
    {
        // The installer passes both names of the Application Pool Identity and leaves the choice
        // to the tool, which compares the server's host with the computer it is running on.
        _database.HostName = Environment.MachineName;

        Assert.Equal(DeploymentRunner.Succeeded, await RunAsync(
            "grant-data-access",
            "--connection-string", "Server=(local);Database=TameMyCertsAcme",
            "--account", @"CONTOSO\ACME01$",
            "--virtual-account", @"IIS APPPOOL\TameMyCerts ACME Server"));

        Assert.Equal([@"IIS APPPOOL\TameMyCerts ACME Server"], _database.Granted);
    }

    [Fact]
    public async Task Prepares_the_Diagnostic_Log_directory()
    {
        using TemporaryDirectory parent = new();
        string path = Path.Combine(parent.Path, "logs");

        Assert.Equal(DeploymentRunner.Succeeded, await RunAsync(
            "prepare-log-directory", "--path", path, "--account", WindowsIdentity.GetCurrent().Name));

        Assert.True(Directory.Exists(path));
    }

    [Fact]
    public async Task Takes_the_two_directories_above_the_default_one_as_the_products_own()
    {
        // The default under the machine's program data, where anyone may create the directories
        // above it before the installation does.
        string path = Path.Combine(_programData.Path, "TameMyCerts", "ACME-Server", "logs");

        Assert.Equal(DeploymentRunner.Succeeded, await RunAsync(
            "prepare-log-directory", "--path", path, "--account", WindowsIdentity.GetCurrent().Name));

        Assert.True(new DirectoryInfo(Path.Combine(_programData.Path, "TameMyCerts")).GetAccessControl().AreAccessRulesProtected);
        Assert.True(new DirectoryInfo(Path.Combine(_programData.Path, "TameMyCerts", "ACME-Server")).GetAccessControl().AreAccessRulesProtected);
    }

    [Fact]
    public async Task A_junction_in_place_of_the_directory_is_a_failure_the_installer_stops_on()
    {
        using TemporaryDirectory parent = new();
        using TemporaryDirectory elsewhere = new();
        string path = Path.Combine(parent.Path, "logs");
        Junction.CreateOrSkip(path, elsewhere.Path);

        Assert.Equal(DeploymentRunner.Failed, await RunAsync(
            "prepare-log-directory", "--path", path, "--account", WindowsIdentity.GetCurrent().Name));

        Assert.Contains("is a junction, a symbolic link or another reparse point", _output.ToString());
    }

    [Fact]
    public async Task Writes_the_settings_a_deployment_has_of_its_own()
    {
        using TemporaryDirectory directory = new();
        string path = Path.Combine(directory.Path, SettingsFile.FileName);

        Assert.Equal(DeploymentRunner.Succeeded, await RunAsync(
            "write-settings",
            "--path", path,
            "--base-url", "https://acme.contoso.com",
            "--connection-string", "Server=(local);Database=TameMyCertsAcme",
            "--log-directory", @"C:\ProgramData\TameMyCerts\ACME-Server\logs"));

        string json = File.ReadAllText(path);
        Assert.Contains("\"BaseUrl\": \"https://acme.contoso.com\"", json);
        Assert.Contains("\"ConnectionString\": \"Server=(local);Database=TameMyCertsAcme\"", json);
        Assert.Contains("\"Directory\"", json);
    }

    [Fact]
    public async Task Writing_settings_with_nothing_to_write_is_a_misuse_rather_than_a_file_of_nothing()
    {
        using TemporaryDirectory directory = new();

        Assert.Equal(DeploymentRunner.Misused, await RunAsync(
            "write-settings", "--path", Path.Combine(directory.Path, SettingsFile.FileName)));

        Assert.Contains("needs at least one setting to write", _output.ToString());
    }

    [Fact]
    public async Task Writing_settings_with_a_SQL_login_in_the_connection_string_is_refused_and_writes_nothing()
    {
        using TemporaryDirectory directory = new();
        string path = Path.Combine(directory.Path, SettingsFile.FileName);

        Assert.Equal(DeploymentRunner.Misused, await RunAsync(
            "write-settings",
            "--path", path,
            "--connection-string", "Server=(local);Database=TameMyCertsAcme;User ID=acme;Password=hunter2"));

        Assert.False(File.Exists(path));
        Assert.Contains("carries a SQL Server login", _output.ToString());
        Assert.DoesNotContain("hunter2", _output.ToString());
    }

    [Fact]
    public async Task Provisioning_by_hand_may_use_a_SQL_login_because_nothing_keeps_it()
    {
        _database.Applied = [];

        Assert.Equal(DeploymentRunner.Succeeded, await RunAsync(
            "provision-database",
            "--connection-string", "Server=(local);Database=TameMyCertsAcme;User ID=sa;Password=hunter2"));
    }

    [Fact]
    public async Task A_verb_this_tool_does_not_have_is_a_misuse_and_prints_the_ones_it_does()
    {
        Assert.Equal(DeploymentRunner.Misused, await RunAsync("migrate"));

        string said = _output.ToString();
        Assert.Contains("'migrate' is not one of this tool's verbs.", said);
        Assert.Contains("provision-database", said);
        Assert.Contains("grant-data-access", said);
        Assert.Contains("prepare-log-directory", said);
        Assert.Contains("write-settings", said);
    }

    [Fact]
    public async Task An_unreadable_command_line_is_a_misuse_and_prints_the_usage()
    {
        Assert.Equal(DeploymentRunner.Misused, await RunAsync());

        // The installer's log carries this text, and an administrator repairing by hand reads it.
        Assert.Equal(
            string.Join(
                Environment.NewLine,
                "A verb is required.",
                "",
                "Usage:",
                "  provision-database    [--connection-string <connection string>] [--settings <file>]",
                "  grant-data-access     [--connection-string <connection string>] [--settings <file>]",
                @"                          --account <DOMAIN\name> [--virtual-account <IIS APPPOOL\pool>]",
                @"  prepare-log-directory --path <directory> --account <DOMAIN\name>",
                "  withdraw-data-access  [--connection-string <connection string>] [--settings <file>]",
                @"                          --account <DOMAIN\name> [--virtual-account <IIS APPPOOL\pool>]",
                @"  withdraw-log-directory-access --path <directory> --account <DOMAIN\name>",
                "  write-settings        --path <file> [--base-url <url>] [--connection-string <connection string>]",
                "                          [--log-directory <directory>]",
                ""),
            _output.ToString());
    }

    [Fact]
    public async Task A_verb_that_needs_a_connection_string_and_has_none_says_so()
    {
        Assert.Equal(DeploymentRunner.Misused, await RunAsync("provision-database"));

        Assert.Contains("provision-database needs --connection-string, or --settings", _output.ToString());
    }

    [Fact]
    public async Task A_repair_is_not_given_the_connection_string_and_reads_it_from_the_settings_file()
    {
        using TemporaryDirectory directory = new();
        string settings = Path.Combine(directory.Path, SettingsFile.FileName);
        File.WriteAllText(settings, """{ "Acme": { "ConnectionString": "Server=sql;Database=Kept" } }""");
        string? used = null;
        _database.Applied = [];

        int exitCode = await new DeploymentRunner(
                connectionString =>
                {
                    used = connectionString;

                    return _database;
                },
                () => "CONTOSO",
                WindowsIdentity.GetCurrent().User!,
                _programData.Path,
                _output)
            .RunAsync(["provision-database", "--connection-string", "", "--settings", settings], TestContext.Current.CancellationToken);

        Assert.Equal(DeploymentRunner.Succeeded, exitCode);
        Assert.Equal("Server=sql;Database=Kept", used);
        Assert.True(_database.WasMigrated);
        Assert.StartsWith($"Using the connection string in {settings}.{Environment.NewLine}", _output.ToString());
    }

    [Fact]
    public async Task A_connection_string_on_the_command_line_wins_over_the_settings_file()
    {
        using TemporaryDirectory directory = new();
        string settings = Path.Combine(directory.Path, SettingsFile.FileName);
        File.WriteAllText(settings, """{ "Acme": { "ConnectionString": "Server=sql;Database=Kept" } }""");
        string? used = null;

        await new DeploymentRunner(
                connectionString =>
                {
                    used = connectionString;

                    return _database;
                },
                () => "CONTOSO",
                WindowsIdentity.GetCurrent().User!,
                _programData.Path,
                _output)
            .RunAsync(
                [
                    "grant-data-access", "--connection-string", "Server=sql;Database=Given", "--settings", settings,
                    "--account", @"CONTOSO\ACME01$",
                ],
                TestContext.Current.CancellationToken);

        Assert.Equal("Server=sql;Database=Given", used);
        Assert.Equal([@"CONTOSO\ACME01$"], _database.Granted);
    }

    [Fact]
    public async Task A_settings_file_that_holds_no_connection_string_does_not_stand_in_for_one()
    {
        using TemporaryDirectory directory = new();
        string settings = Path.Combine(directory.Path, SettingsFile.FileName);
        File.WriteAllText(settings, """{ "Acme": { "BaseUrl": "https://acme.contoso.com" } }""");

        Assert.Equal(DeploymentRunner.Misused, await RunAsync("provision-database", "--settings", settings));

        Assert.Contains("provision-database needs --connection-string, or --settings", _output.ToString());
    }

    [Theory]
    [InlineData(@"D:\Logs\TameMyCerts")]
    [InlineData(@"D:\Logs\TameMyCerts\.")]
    [InlineData(@"D:\Logs\TameMyCerts\\.")]
    public async Task Writes_the_log_directory_in_one_form_however_the_installer_passed_it(string given)
    {
        using TemporaryDirectory directory = new();
        string path = Path.Combine(directory.Path, SettingsFile.FileName);

        Assert.Equal(DeploymentRunner.Succeeded, await RunAsync(
            "write-settings", "--path", path, "--log-directory", given));

        Assert.Contains("\"Directory\": \"D:\\\\Logs\\\\TameMyCerts\"", File.ReadAllText(path));
    }

    [Fact]
    public async Task Writing_settings_writes_only_the_keys_given_and_leaves_the_others_as_they_were()
    {
        using TemporaryDirectory directory = new();
        string path = Path.Combine(directory.Path, SettingsFile.FileName);
        File.WriteAllText(path, """{ "Acme": { "BaseUrl": "https://acme.contoso.com:8443", "ConnectionString": "Server=sql" } }""");

        Assert.Equal(DeploymentRunner.Succeeded, await RunAsync(
            "write-settings", "--path", path, "--base-url", "", "--connection-string", "", "--log-directory", @"D:\Logs"));

        string json = File.ReadAllText(path);
        Assert.Contains("\"BaseUrl\": \"https://acme.contoso.com:8443\"", json);
        Assert.Contains("\"ConnectionString\": \"Server=sql\"", json);
        Assert.Contains("\"Directory\":", json);
        Assert.Contains("Logs", json);
    }

    [Fact]
    public async Task Withdraws_data_access_using_the_connection_string_in_the_settings_file()
    {
        using TemporaryDirectory directory = new();
        string settings = Path.Combine(directory.Path, SettingsFile.FileName);
        File.WriteAllText(settings, """{ "Acme": { "ConnectionString": "Server=sql;Database=Kept" } }""");

        Assert.Equal(DeploymentRunner.Succeeded, await RunAsync(
            "withdraw-data-access",
            "--settings", settings,
            "--account", @"CONTOSO\acme$",
            "--virtual-account", ""));

        Assert.Equal([@"CONTOSO\acme$"], _database.Withdrawn);
    }

    [Fact]
    public async Task Withdrawing_data_access_with_no_connection_string_to_find_is_a_warning_and_a_failure_not_a_misuse()
    {
        // An uninstall goes on without it, so the step says what it left instead of printing usage.
        Assert.Equal(DeploymentRunner.Failed, await RunAsync(
            "withdraw-data-access", "--account", @"CONTOSO\acme$", "--virtual-account", @"IIS APPPOOL\Pool"));

        string said = _output.ToString();
        Assert.Contains(@"Warning: could not reach the database to withdraw the data access of CONTOSO\acme$ and IIS APPPOOL\Pool", said);
        Assert.Contains("withdraw-data-access needs --connection-string", said);
        Assert.DoesNotContain("Usage:", said);
        Assert.Empty(_database.Withdrawn);
    }

    [Fact]
    public async Task Withdrawing_data_access_with_no_database_to_reach_names_only_the_accounts_given()
    {
        Assert.Equal(DeploymentRunner.Failed, await RunAsync("withdraw-data-access", "--account", @"CONTOSO\acme$"));

        Assert.Equal(
            @"Warning: could not reach the database to withdraw the data access of CONTOSO\acme$: withdraw-data-access " +
            "needs --connection-string, or --settings naming a settings file that holds one. Their database users were " +
            "left in place. Drop them by hand when the ACME Server is no longer to use the database." + Environment.NewLine,
            _output.ToString());
    }

    [Fact]
    public async Task Withdrawing_data_access_from_a_server_that_does_not_answer_fails_with_a_warning()
    {
        _database.Unreachable = true;

        Assert.Equal(DeploymentRunner.Failed, await RunAsync(
            "withdraw-data-access",
            "--connection-string", "Server=(local);Database=TameMyCertsAcme",
            "--account", @"CONTOSO\acme$"));

        Assert.Contains("Warning: could not withdraw the data access of CONTOSO\\acme$", _output.ToString());
    }

    [Fact]
    public async Task Withdraws_the_log_directory_entry_of_the_account_and_keeps_the_directory()
    {
        using TemporaryDirectory parent = new();
        string path = Path.Combine(parent.Path, "logs");
        string account = WindowsIdentity.GetCurrent().Name;
        _ = await RunAsync("prepare-log-directory", "--path", path, "--account", account);

        Assert.Equal(DeploymentRunner.Succeeded, await RunAsync(
            "withdraw-log-directory-access", "--path", path, "--account", account));

        Assert.True(Directory.Exists(path));
        Assert.Contains("may no longer write", _output.ToString());
    }

    [Fact]
    public async Task A_withdrawal_without_an_account_is_a_misuse()
    {
        Assert.Equal(DeploymentRunner.Misused, await RunAsync("withdraw-data-access"));
        Assert.Equal(DeploymentRunner.Misused, await RunAsync("withdraw-log-directory-access", "--path", @"C:\logs"));
    }

    private Task<int> RunAsync(params string[] arguments) =>
        new DeploymentRunner(_ => _database, () => "CONTOSO", WindowsIdentity.GetCurrent().User!, _programData.Path, _output).RunAsync(arguments, TestContext.Current.CancellationToken);
}
