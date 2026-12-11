using Microsoft.Data.SqlClient;
using TameMyCerts.Acme.Persistence.SqlServer;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Persistence.Tests.SqlServer;

/// <summary>
/// The application lock itself, on the server the SQL Server tier provides: the adapter carries no
/// logic, but <c>sp_getapplock</c> has to refuse a second holder at once, let go when the holder
/// does, and be granted under the data roles the Enrollment Identity holds.
/// </summary>
public sealed class SqlServerWorkUnitLockTests : IDisposable
{
    private const string Resource = "TameMyCerts.Acme.Retention";

    private readonly TestDatabaseConnection _database = TestDatabaseConnection.Open();
    private readonly List<AcmeDbContext> _contexts = [];

    public void Dispose()
    {
        foreach (AcmeDbContext context in _contexts)
        {
            context.Dispose();
        }

        _database.Dispose();
    }

    private SqlServerWorkUnitLock Node()
    {
        AcmeDbContext context = _database.NewContext();
        _contexts.Add(context);

        return new SqlServerWorkUnitLock(context);
    }

    private static void SkipUnlessSqlServer() =>
        Assert.SkipWhen(TestDatabaseConnection.SqlServer is null, "Set " + TestDatabaseConnection.SqlServerVariable + " to run against SQL Server.");

    [Fact]
    public async Task A_second_node_is_refused_the_lock_at_once_while_the_first_holds_it()
    {
        SkipUnlessSqlServer();
        CancellationToken cancellation = TestContext.Current.CancellationToken;

        await using IAsyncDisposable? first = await Node().TryAcquireAsync(Resource, cancellation);
        IAsyncDisposable? second = await Node().TryAcquireAsync(Resource, cancellation);

        Assert.NotNull(first);
        Assert.Null(second);
    }

    [Fact]
    public async Task Another_unit_s_lock_is_granted_beside_it()
    {
        SkipUnlessSqlServer();
        CancellationToken cancellation = TestContext.Current.CancellationToken;

        await using IAsyncDisposable? retention = await Node().TryAcquireAsync(Resource, cancellation);
        await using IAsyncDisposable? cacheExpiry = await Node().TryAcquireAsync("TameMyCerts.Acme.Certificate cache expiry", cancellation);

        Assert.NotNull(retention);
        Assert.NotNull(cacheExpiry);
    }

    [Fact]
    public async Task The_lock_is_granted_again_once_its_holder_has_released_it()
    {
        SkipUnlessSqlServer();
        CancellationToken cancellation = TestContext.Current.CancellationToken;

        IAsyncDisposable? first = await Node().TryAcquireAsync(Resource, cancellation);
        await first!.DisposeAsync();
        await using IAsyncDisposable? second = await Node().TryAcquireAsync(Resource, cancellation);

        Assert.NotNull(second);
    }

    [Fact]
    public async Task The_data_roles_the_Enrollment_Identity_holds_are_enough_to_take_the_lock()
    {
        SkipUnlessSqlServer();
        CancellationToken cancellation = TestContext.Current.CancellationToken;

        // A user with no login stands in for the Enrollment Identity: the two data roles the
        // installer grants (SqlServerDataAccessDefinition), and nothing else.
        await using SqlConnection connection = new(_database.ConnectionString);
        await connection.OpenAsync(cancellation);
        await using SqlCommand command = connection.CreateCommand();
        command.CommandText =
            "CREATE USER [acme_runtime] WITHOUT LOGIN; " +
            "ALTER ROLE [db_datareader] ADD MEMBER [acme_runtime]; " +
            "ALTER ROLE [db_datawriter] ADD MEMBER [acme_runtime]; " +
            "EXECUTE AS USER = N'acme_runtime'; " +
            "DECLARE @granted int; " +
            "EXEC @granted = sp_getapplock @Resource = N'" + Resource + "', @LockMode = 'Exclusive', @LockOwner = 'Session', @LockTimeout = 0; " +
            "EXEC sp_releaseapplock @Resource = N'" + Resource + "', @LockOwner = 'Session'; " +
            "REVERT; " +
            "SELECT @granted;";

        object? granted = await command.ExecuteScalarAsync(cancellation);

        Assert.Equal(0, granted);
    }
}
