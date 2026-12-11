using TameMyCerts.Acme.Persistence.Schema;

namespace TameMyCerts.Acme.Deployment.Tests;

/// <summary>
/// A database as the deployment steps see one: whether it is there, what schema it carries, and
/// what was done to it.
/// </summary>
public sealed class FakeDatabaseDeploymentTarget : IDatabaseDeploymentTarget
{
    public string DatabaseName => "TameMyCertsAcme";

    /// <summary>Whether the server already has it. Creating it makes this true.</summary>
    public bool Exists { get; set; } = true;

    /// <summary>What the database records as applied, which creating it empties.</summary>
    public List<string> Applied { get; set; } = [InitialMigration];

    /// <summary>The migrations these binaries know.</summary>
    public List<string> Known { get; set; } = [InitialMigration];

    public bool WasCreated { get; private set; }

    public bool WasMigrated { get; private set; }

    public List<string> Granted { get; } = [];

    /// <summary>The computer the server says it runs on. Another host, unless a test says otherwise.</summary>
    public string HostName { get; set; } = "SQL01";

    /// <summary>Whether a step asked where the server runs, which a gMSA deployment has no reason to.</summary>
    public bool WasAskedWhereItRuns { get; private set; }

    public const string InitialMigration = "20260101000000_FakeFirstMigration";

    public Task<bool> ExistsAsync(CancellationToken cancellationToken) =>
        Unreachable ? throw new InvalidOperationException("SQL Server is not reachable.") : Task.FromResult(Exists);

    public Task CreateAsync(CancellationToken cancellationToken)
    {
        WasCreated = true;
        Exists = true;
        Applied = [];

        return Task.CompletedTask;
    }

    public Task<DatabaseSchemaState> InspectAsync(CancellationToken cancellationToken) =>
        Task.FromResult(DatabaseSchemaState.Compare(Known, Applied));

    public Task ApplyAsync(CancellationToken cancellationToken)
    {
        WasMigrated = true;
        Applied = [.. Known];

        return Task.CompletedTask;
    }

    public Task<string> HostNameAsync(CancellationToken cancellationToken)
    {
        WasAskedWhereItRuns = true;

        return Task.FromResult(HostName);
    }

    public Task GrantDataAccessAsync(string account, CancellationToken cancellationToken)
    {
        Granted.Add(account);

        return Task.CompletedTask;
    }

    /// <summary>The accounts whose database user was dropped.</summary>
    public List<string> Withdrawn { get; } = [];

    /// <summary>Accounts whose withdrawal fails, as a drop of a user that owns a schema does.</summary>
    public HashSet<string> WithdrawalRefusedFor { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Whether the server cannot be reached at all.</summary>
    public bool Unreachable { get; set; }

    public Task WithdrawDataAccessAsync(string account, CancellationToken cancellationToken)
    {
        if (WithdrawalRefusedFor.Contains(account))
        {
            throw new InvalidOperationException($"Cannot drop the user '{account}'.");
        }

        Withdrawn.Add(account);

        return Task.CompletedTask;
    }
}
