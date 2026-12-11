namespace TameMyCerts.Acme.Deployment.Tests;

/// <summary>
/// The installer's database step (ADR 0029): create what is not there, migrate what is behind, and
/// refuse what a later version made. It runs on a first install and again on every upgrade, against
/// a machine where it has already run.
/// </summary>
public sealed class DatabaseProvisioningTests : IDisposable
{
    private readonly StringWriter _output = new();

    public void Dispose() => _output.Dispose();

    [Fact]
    public async Task Creates_the_database_and_applies_every_migration_on_a_first_install()
    {
        FakeDatabaseDeploymentTarget database = new() { Exists = false };

        Assert.True(await DatabaseProvisioning.ProvisionAsync(database, _output, TestContext.Current.CancellationToken));

        Assert.True(database.WasCreated);
        Assert.True(database.WasMigrated);
        Assert.Equal(
            [
                "Creating the database TameMyCertsAcme.",
                "Applying 1 migrations, the first being 20260101000000_FakeFirstMigration.",
                "The schema is now the one these binaries were built for.",
            ],
            Said());
    }

    [Fact]
    public async Task Leaves_an_existing_database_alone_and_migrates_it()
    {
        // The administrator created the database themselves, or restored one. Nothing is recreated:
        // creating it again would fail, and dropping it is never this tool's decision.
        FakeDatabaseDeploymentTarget database = new() { Applied = [] };

        Assert.True(await DatabaseProvisioning.ProvisionAsync(database, _output, TestContext.Current.CancellationToken));

        Assert.False(database.WasCreated);
        Assert.True(database.WasMigrated);
        Assert.Contains("is already there", _output.ToString());
    }

    [Fact]
    public async Task Applies_only_what_is_missing_on_an_upgrade_and_says_where_the_gap_starts()
    {
        FakeDatabaseDeploymentTarget database = new()
        {
            Known = [FakeDatabaseDeploymentTarget.InitialMigration, "20270101000000_SomethingLater"],
            Applied = [FakeDatabaseDeploymentTarget.InitialMigration],
        };

        Assert.True(await DatabaseProvisioning.ProvisionAsync(database, _output, TestContext.Current.CancellationToken));

        Assert.True(database.WasMigrated);
        Assert.Contains("Applying 1 migrations, the first being 20270101000000_SomethingLater.", _output.ToString());
    }

    [Fact]
    public async Task Does_nothing_to_a_database_whose_schema_is_already_current()
    {
        // The upgrade that carries no schema change, and the administrator running the step twice.
        FakeDatabaseDeploymentTarget database = new();

        Assert.True(await DatabaseProvisioning.ProvisionAsync(database, _output, TestContext.Current.CancellationToken));

        Assert.False(database.WasMigrated);
        Assert.Contains("already the one these binaries were built for", _output.ToString());
    }

    [Fact]
    public async Task Refuses_a_database_a_later_version_made_rather_than_migrating_over_it()
    {
        // The blocked downgrade. The Windows Installer blocks one of its own, but this step is also
        // run by hand, and touching such a database is how an audit trail's home gets corrupted.
        FakeDatabaseDeploymentTarget database = new() { Applied = ["29990101000000_FromTheFuture"] };

        Assert.False(await DatabaseProvisioning.ProvisionAsync(database, _output, TestContext.Current.CancellationToken));

        Assert.False(database.WasMigrated);
        Assert.Contains("newer than these binaries", _output.ToString());
        Assert.Contains("restore the database from the backup", _output.ToString());
    }

    [Fact]
    public async Task Grants_the_account_data_access_and_says_what_it_did_not_grant()
    {
        FakeDatabaseDeploymentTarget database = new();

        Assert.True(await GrantAsync(database, virtualAccount: string.Empty, thisHost: "ACME01"));

        Assert.Equal([@"CONTOSO\ACME01$"], database.Granted);
        Assert.Equal(
            [
                @"CONTOSO\ACME01$ may now read and write the data in TameMyCertsAcme, through the roles db_datareader and " +
                "db_datawriter. It holds nothing over the schema: a later upgrade migrates the database under the " +
                "installing administrator's credentials, not the ACME Server's identity.",
            ],
            Said());
    }

    [Fact]
    public async Task An_Enrollment_Identity_with_one_name_is_granted_without_asking_where_SQL_Server_runs()
    {
        // A gMSA or domain user is the same name on this host and over the network, so where SQL
        // Server runs makes no difference, and the installer passes no second name.
        FakeDatabaseDeploymentTarget database = new() { HostName = "ACME01" };

        await GrantAsync(database, virtualAccount: string.Empty, thisHost: "ACME01");

        Assert.False(database.WasAskedWhereItRuns);
        Assert.Equal([@"CONTOSO\ACME01$"], database.Granted);
    }

    [Fact]
    public async Task Grants_the_virtual_account_when_SQL_Server_runs_on_this_host()
    {
        // The default deployment with a SQL Server beside it (ADR 0057): the connection arrives as
        // the application pool's virtual account, and a grant to the machine account would leave
        // the ACME Server unable to connect. The names are compared as NetBIOS names, whose case
        // means nothing.
        FakeDatabaseDeploymentTarget database = new() { HostName = "acme01" };

        Assert.True(await GrantAsync(database, virtualAccount: @"IIS APPPOOL\TameMyCerts ACME Server", thisHost: "ACME01"));

        Assert.Equal([@"IIS APPPOOL\TameMyCerts ACME Server"], database.Granted);
        Assert.Equal(
            @"SQL Server runs on this host, acme01, so the ACME Server's connections arrive from " +
            @"IIS APPPOOL\TameMyCerts ACME Server rather than CONTOSO\ACME01$.",
            Said()[0]);
    }

    [Fact]
    public async Task Grants_the_machine_account_when_SQL_Server_runs_on_another_host()
    {
        FakeDatabaseDeploymentTarget database = new() { HostName = "SQL01" };

        Assert.True(await GrantAsync(database, virtualAccount: @"IIS APPPOOL\TameMyCerts ACME Server", thisHost: "ACME01"));

        Assert.Equal([@"CONTOSO\ACME01$"], database.Granted);
        Assert.Contains("SQL Server runs on SQL01", _output.ToString());
    }

    [Fact]
    public async Task Names_the_machine_account_in_the_domain_the_computer_is_joined_to()
    {
        // The installer cannot know the computer's domain and passes HOST$ alone; the installing
        // administrator's own domain, which is what the environment holds, is never consulted.
        FakeDatabaseDeploymentTarget database = new() { HostName = "SQL01" };

        Assert.True(await GrantAsync(
            database, virtualAccount: string.Empty, thisHost: "ACME01", account: "acme01$", computerDomain: "CHILD"));

        Assert.Equal([@"CHILD\acme01$"], database.Granted);
    }

    [Fact]
    public async Task Grants_an_account_that_carries_its_domain_as_given()
    {
        FakeDatabaseDeploymentTarget database = new();

        Assert.True(await GrantAsync(
            database, virtualAccount: string.Empty, thisHost: "ACME01", account: @"OTHER\ACME01$", computerDomain: "CHILD"));

        Assert.Equal([@"OTHER\ACME01$"], database.Granted);
    }

    [Fact]
    public async Task Refuses_to_grant_a_machine_account_the_computer_does_not_have()
    {
        FakeDatabaseDeploymentTarget database = new() { HostName = "SQL01" };

        Assert.False(await GrantAsync(
            database, virtualAccount: @"IIS APPPOOL\TameMyCerts ACME Server", thisHost: "ACME01", account: "ACME01$", computerDomain: null));

        Assert.Empty(database.Granted);
        Assert.Equal(
            [
                "SQL Server runs on SQL01, so the ACME Server's connections arrive from ACME01$.",
                "This computer is not joined to a domain, so it has no machine account for SQL Server to recognise the " +
                "ACME Server's connections by. Join the computer to a domain, or give DATAACCESSACCOUNT (or " +
                "ENROLLMENTACCOUNT) the account to grant.",
            ],
            Said());
    }

    [Fact]
    public async Task Grants_the_virtual_account_on_a_computer_joined_to_no_domain_when_SQL_Server_runs_on_it()
    {
        FakeDatabaseDeploymentTarget database = new() { HostName = "ACME01" };

        Assert.True(await GrantAsync(
            database, virtualAccount: @"IIS APPPOOL\TameMyCerts ACME Server", thisHost: "ACME01", account: "ACME01$", computerDomain: null));

        Assert.Equal([@"IIS APPPOOL\TameMyCerts ACME Server"], database.Granted);
    }

    [Fact]
    public async Task Withdraws_the_database_user_of_each_name_the_installation_granted()
    {
        FakeDatabaseDeploymentTarget database = new();

        Assert.True(await WithdrawAsync(database, account: "ACME01$", virtualAccount: @"IIS APPPOOL\TameMyCerts ACME Server"));

        Assert.Equal([@"CONTOSO\ACME01$", @"IIS APPPOOL\TameMyCerts ACME Server"], database.Withdrawn);
        Assert.Contains(@"CONTOSO\ACME01$ no longer has a user in TameMyCertsAcme", _output.ToString());
    }

    [Fact]
    public async Task Withdraws_a_gMSA_as_remembered_and_has_no_virtual_account_to_withdraw()
    {
        FakeDatabaseDeploymentTarget database = new();

        Assert.True(await WithdrawAsync(database, account: @"CONTOSO\acme$", virtualAccount: string.Empty));

        Assert.Equal([@"CONTOSO\acme$"], database.Withdrawn);
    }

    [Fact]
    public async Task Skips_the_machine_account_of_a_computer_joined_to_no_domain_because_none_was_granted()
    {
        FakeDatabaseDeploymentTarget database = new();

        Assert.True(await WithdrawAsync(
            database, account: "ACME01$", virtualAccount: @"IIS APPPOOL\TameMyCerts ACME Server", computerDomain: null));

        Assert.Equal([@"IIS APPPOOL\TameMyCerts ACME Server"], database.Withdrawn);
    }

    [Fact]
    public async Task Has_nothing_to_withdraw_from_a_database_that_is_not_there()
    {
        FakeDatabaseDeploymentTarget database = new() { Exists = false };

        Assert.True(await WithdrawAsync(database, account: "ACME01$", virtualAccount: string.Empty));

        Assert.Empty(database.Withdrawn);
        Assert.Contains("is not there", _output.ToString());
    }

    [Fact]
    public async Task An_unreachable_server_is_a_warning_naming_each_user_that_was_left_and_not_an_exception()
    {
        FakeDatabaseDeploymentTarget database = new() { Unreachable = true };

        Assert.False(await WithdrawAsync(database, account: "ACME01$", virtualAccount: @"IIS APPPOOL\Pool"));

        string said = _output.ToString();
        Assert.Contains(@"Warning: could not withdraw the data access of CONTOSO\ACME01$ from TameMyCertsAcme", said);
        Assert.Contains(@"Warning: could not withdraw the data access of IIS APPPOOL\Pool from TameMyCertsAcme", said);
        Assert.Contains("SQL Server is not reachable.", said);
        Assert.Contains("were left in place", said);
    }

    [Fact]
    public async Task A_user_that_cannot_be_dropped_is_reported_and_the_others_are_still_withdrawn()
    {
        FakeDatabaseDeploymentTarget database = new();
        _ = database.WithdrawalRefusedFor.Add(@"CONTOSO\ACME01$");

        Assert.False(await WithdrawAsync(database, account: "ACME01$", virtualAccount: @"IIS APPPOOL\Pool"));

        Assert.Equal([@"IIS APPPOOL\Pool"], database.Withdrawn);
        Assert.Equal(
            @"Warning: could not withdraw the data access of CONTOSO\ACME01$ from TameMyCertsAcme: Cannot drop the user " +
            @"'CONTOSO\ACME01$'. Its database user, and the roles db_datareader and db_datawriter it holds through it, " +
            "were left in place. Drop the user by hand when the ACME Server is no longer to use the database.",
            Said()[0]);
    }

    /// <summary>What the step said, line by line.</summary>
    private string[] Said() => _output.ToString().Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries);

    private Task<bool> WithdrawAsync(
        FakeDatabaseDeploymentTarget database,
        string account,
        string virtualAccount,
        string? computerDomain = "CONTOSO") =>
        DatabaseProvisioning.WithdrawDataAccessAsync(
            database,
            account,
            virtualAccount,
            "ACME01",
            computerDomain,
            _output,
            TestContext.Current.CancellationToken);

    private Task<bool> GrantAsync(
        FakeDatabaseDeploymentTarget database,
        string virtualAccount,
        string thisHost,
        string account = @"CONTOSO\ACME01$",
        string? computerDomain = "CONTOSO") =>
        DatabaseProvisioning.GrantDataAccessAsync(
            database,
            account,
            virtualAccount,
            thisHost,
            computerDomain,
            _output,
            TestContext.Current.CancellationToken);
}
