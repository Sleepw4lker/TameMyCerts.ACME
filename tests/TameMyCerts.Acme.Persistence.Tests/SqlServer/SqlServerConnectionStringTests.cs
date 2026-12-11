using Microsoft.Data.SqlClient;
using TameMyCerts.Acme.Persistence.SqlServer;

namespace TameMyCerts.Acme.Persistence.Tests.SqlServer;

/// <summary>
/// The connection string the ACME Server keeps authenticates with integrated security, as the
/// Enrollment Identity the installer grants data access, never with a SQL Server login (ADR 0035).
/// </summary>
public sealed class SqlServerConnectionStringTests
{
    [Theory]
    [InlineData("Server=sql.contoso.com;Database=TameMyCertsAcme;Integrated Security=true;Encrypt=true")]
    [InlineData("Data Source=(local);Initial Catalog=TameMyCertsAcme;Trusted_Connection=yes")]
    [InlineData("Server=(local);Database=TameMyCertsAcme")]
    public void Keeps_a_connection_string_without_a_SQL_login(string connectionString)
    {
        Assert.Null(SqlServerConnectionString.Refusal(connectionString));
    }

    [Theory]
    [InlineData("Server=(local);Database=TameMyCertsAcme;User ID=acme;Password=hunter2")]
    [InlineData("Server=(local);Database=TameMyCertsAcme;uid=acme;pwd=hunter2")]
    [InlineData("Server=(local);Database=TameMyCertsAcme;User=acme")]
    [InlineData("Server=(local);Database=TameMyCertsAcme;Password = hunter2")]
    [InlineData("Server=(local);Database=TameMyCertsAcme;Integrated Security=true;Password=hunter2")]
    public void Refuses_a_SQL_login_under_any_of_its_spellings_and_never_repeats_the_password(string connectionString)
    {
        string? refusal = SqlServerConnectionString.Refusal(connectionString);

        Assert.Equal(
            "The connection string carries a SQL Server login (User ID or Password). The ACME Server " +
            "connects with integrated security, as its Enrollment Identity, which is the login the " +
            "installer grants data access: remove User ID and Password and set Integrated Security=true.",
            refusal);
    }

    [Theory]
    [InlineData("Server=sql.contoso.com;Database=TameMyCertsAcme;Authentication=ActiveDirectoryDefault")]
    [InlineData("Server=sql.contoso.com;Database=TameMyCertsAcme;Authentication=Active Directory Integrated")]
    [InlineData("Server=sql.contoso.com;Database=TameMyCertsAcme;Integrated Security=true;Authentication=SqlPassword")]
    public void Refuses_the_Authentication_keyword_with_any_method(string connectionString)
    {
        string? refusal = SqlServerConnectionString.Refusal(connectionString);

        Assert.Equal(
            "The connection string sets the Authentication keyword. The ACME Server connects with " +
            "integrated security, as its Enrollment Identity, and takes no other authentication " +
            "method, neither a SQL Server login nor Microsoft Entra ID: remove Authentication and " +
            "set Integrated Security=true.",
            refusal);
    }

    [Theory]
    [InlineData("Server=(local);Database=TameMyCertsAcme;Pasword=hunter2")]
    [InlineData("Server=(local);Database=TameMyCertsAcme;Encrypt=hunter2")]
    [InlineData("Server=(local);Database='TameMyCertsAcme;hunter2")]
    public void Refuses_a_string_SQL_Server_cannot_read_without_quoting_it(string connectionString)
    {
        string? refusal = SqlServerConnectionString.Refusal(connectionString);

        Assert.Equal(
            "The connection string is not one SQL Server can read: check its keywords and the " +
            "separators between them.",
            refusal);
    }

    [Fact]
    public void A_missing_connection_string_is_the_caller_s_error_rather_than_one_to_keep()
    {
        Assert.Throws<ArgumentNullException>(() => SqlServerConnectionString.Refusal(null!));
    }

    [Fact]
    public void Sets_the_command_timeout_and_the_pool_size_the_ACME_Server_is_sized_for_when_the_string_leaves_them_out()
    {
        SqlConnectionStringBuilder kept = new(SqlServerConnectionString.WithDefaults("Server=(local);Database=TameMyCertsAcme;Integrated Security=true"));

        Assert.Equal(15, kept.CommandTimeout);
        Assert.Equal(100, kept.MaxPoolSize);

        // Written into the string, so that the pool does not change size with SqlClient's own default.
        Assert.True(kept.ShouldSerialize("Max Pool Size"));
        Assert.Equal("(local)", kept.DataSource);
        Assert.Equal("TameMyCertsAcme", kept.InitialCatalog);
        Assert.True(kept.IntegratedSecurity);
    }

    [Theory]
    [InlineData("Server=(local);Command Timeout=60;Max Pool Size=250", 60, 250)]
    [InlineData("Server=(local);command timeout=30", 30, 100)]
    [InlineData("Server=(local);Max Pool Size=20", 15, 20)]
    [InlineData("Server=(local);Command Timeout=0", 0, 100)]
    public void Keeps_the_command_timeout_and_the_pool_size_the_string_sets(string connectionString, int commandTimeout, int maxPoolSize)
    {
        SqlConnectionStringBuilder kept = new(SqlServerConnectionString.WithDefaults(connectionString));

        Assert.Equal(commandTimeout, kept.CommandTimeout);
        Assert.Equal(maxPoolSize, kept.MaxPoolSize);
    }
}
