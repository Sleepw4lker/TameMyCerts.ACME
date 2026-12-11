using TameMyCerts.Acme.Persistence.SqlServer;

namespace TameMyCerts.Acme.Persistence.Tests.SqlServer;

/// <summary>
/// What the installer grants the Enrollment Identity (ADR 0013, ADR 0029): reading and writing the
/// data, and nothing that could change the schema. The database is created and migrated under the
/// installing administrator's credentials, so the identity the ACME Server runs as never needs
/// standing schema rights — and must not hold them, since it is reachable from an HTTP endpoint.
/// </summary>
public sealed class SqlServerDataAccessDefinitionTests
{
    private const string MachineAccount = @"CONTOSO\ACME01$";

    [Fact]
    public void The_login_is_created_at_the_server_only_if_it_is_not_there_already()
    {
        // The installer runs this again on every upgrade, on a machine whose login was created by
        // the first install. Doing it twice must not be an error.
        IReadOnlyList<string> statements = SqlServerDataAccessDefinition.CreateLoginStatements(MachineAccount);

        string statement = Assert.Single(statements);
        Assert.Contains(@"sys.server_principals WHERE name = N'CONTOSO\ACME01$'", statement);
        Assert.Contains(@"CREATE LOGIN [CONTOSO\ACME01$] FROM WINDOWS;", statement);
    }

    [Fact]
    public void The_user_is_mapped_to_the_login_and_put_in_the_two_data_roles()
    {
        // Reading and writing rows, which is all the stores do; the size measurement needs nothing
        // beyond the public role, and there is no stored procedure to execute.
        IReadOnlyList<string> statements = SqlServerDataAccessDefinition.GrantStatements(MachineAccount);

        Assert.Equal(3, statements.Count);
        Assert.Contains(@"CREATE USER [CONTOSO\ACME01$] FOR LOGIN [CONTOSO\ACME01$];", statements[0]);
        Assert.Contains(@"ALTER ROLE [db_datareader] ADD MEMBER [CONTOSO\ACME01$];", statements[1]);
        Assert.Contains(@"ALTER ROLE [db_datawriter] ADD MEMBER [CONTOSO\ACME01$];", statements[2]);
    }

    [Fact]
    public void A_role_membership_is_added_only_if_the_account_is_not_in_that_role_already()
    {
        // The guard is what makes the statement safe to run again on an upgrade, so it is pinned
        // as SQL Server reads it: this account's membership of this role, through both principals.
        IReadOnlyList<string> statements = SqlServerDataAccessDefinition.GrantStatements(MachineAccount);

        Assert.Equal(
            "IF NOT EXISTS (SELECT 1 FROM sys.database_role_members AS membership " +
            "INNER JOIN sys.database_principals AS role ON role.principal_id = membership.role_principal_id " +
            "INNER JOIN sys.database_principals AS member ON member.principal_id = membership.member_principal_id " +
            @"WHERE role.name = N'db_datareader' AND member.name = N'CONTOSO\ACME01$') " +
            @"ALTER ROLE [db_datareader] ADD MEMBER [CONTOSO\ACME01$];",
            statements[1]);
    }

    /// <summary>Everything the installer runs for one account, server-level and database-level.</summary>
    private static IReadOnlyList<string> EveryStatement(string account) =>
    [
        .. SqlServerDataAccessDefinition.CreateLoginStatements(account),
        .. SqlServerDataAccessDefinition.GrantStatements(account),
    ];

    [Fact]
    public void Every_statement_is_guarded_so_that_running_the_installer_again_changes_nothing()
    {
        Assert.All(
            EveryStatement(MachineAccount),
            statement => Assert.StartsWith("IF NOT EXISTS", statement, StringComparison.Ordinal));
    }

    [Fact]
    public void Nothing_granted_can_change_the_schema_or_anything_outside_the_data()
    {
        // The point of the whole arrangement. A reviewer reading this test learns what the
        // Enrollment Identity may do, and a change that widens it fails here.
        IReadOnlyList<string> statements = EveryStatement(MachineAccount);

        foreach (string forbidden in (string[])
            ["db_owner", "db_ddladmin", "db_accessadmin", "db_securityadmin", "sysadmin", "GRANT ", "CONTROL"])
        {
            Assert.All(statements, statement =>
                Assert.DoesNotContain(forbidden, statement, StringComparison.OrdinalIgnoreCase));
        }
    }

    [Fact]
    public void Withdrawing_drops_the_database_user_and_leaves_the_server_login()
    {
        // The user goes with its role memberships. The login is server-wide and other databases may
        // use it, so nothing here touches it, and a user already gone is not an error.
        string statement = Assert.Single(SqlServerDataAccessDefinition.WithdrawStatements(MachineAccount));

        Assert.StartsWith("IF EXISTS", statement, StringComparison.Ordinal);
        Assert.Contains(@"sys.database_principals WHERE name = N'CONTOSO\ACME01$'", statement);
        Assert.Contains(@"DROP USER [CONTOSO\ACME01$];", statement);
        Assert.DoesNotContain("LOGIN", statement, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void An_account_name_is_quoted_so_that_a_bracket_or_a_quote_in_it_stays_in_it()
    {
        IReadOnlyList<string> statements = SqlServerDataAccessDefinition.CreateLoginStatements(@"CON]TOSO\O'Brien");

        Assert.Contains(@"N'CON]TOSO\O''Brien'", statements[0]);
        Assert.Contains(@"[CON]]TOSO\O'Brien]", statements[0]);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("CONTOSO\\ACME\n01$")]
    public void An_account_name_that_is_empty_or_carries_a_control_character_is_refused(string account)
    {
        Assert.Throws<ArgumentException>(() => SqlServerDataAccessDefinition.CreateLoginStatements(account));
        Assert.Throws<ArgumentException>(() => SqlServerDataAccessDefinition.GrantStatements(account));
        Assert.Throws<ArgumentException>(() => SqlServerDataAccessDefinition.WithdrawStatements(account));
    }

    [Fact]
    public void A_refused_account_name_is_called_one_in_the_message()
    {
        ArgumentException refused = Assert.Throws<ArgumentException>(() => SqlServerDataAccessDefinition.GrantStatements(""));

        Assert.Equal("account", refused.ParamName);
        Assert.StartsWith(
            "An account name is between one and 128 characters with no control characters.",
            refused.Message,
            StringComparison.Ordinal);
    }

    [Fact]
    public void An_account_name_longer_than_a_principal_name_can_be_is_refused()
    {
        Assert.Throws<ArgumentException>(() => SqlServerDataAccessDefinition.GrantStatements(new string('a', 129)));
        Assert.NotEmpty(SqlServerDataAccessDefinition.GrantStatements(new string('a', 128)));
    }
}
