using TameMyCerts.Acme.Persistence.Schema;

namespace TameMyCerts.Acme.Deployment;

/// <summary>
/// The database the deployment tool is pointed at, as the steps above it need to see it: something
/// that may or may not be there, carries a schema, and can be told to take this build's.
/// </summary>
/// <remarks>
/// A port rather than the SQL Server code directly, so that what the tool decides — whether to
/// create, whether this is a downgrade, whether there is anything to apply — is covered without a
/// server (ADR 0010). Nothing here takes credentials: the connection carries them, and they are the
/// installing administrator's.
/// </remarks>
public interface IDatabaseDeploymentTarget
{
    /// <summary>What the database is called, for the tool's own output.</summary>
    string DatabaseName { get; }

    /// <summary>Whether the database is there on the server at all.</summary>
    Task<bool> ExistsAsync(CancellationToken cancellationToken);

    /// <summary>Creates it the way ADR 0021 says to: simple recovery, with the log's growth capped.</summary>
    Task CreateAsync(CancellationToken cancellationToken);

    /// <summary>Compares the migrations the database has applied with the ones this build knows.</summary>
    Task<DatabaseSchemaState> InspectAsync(CancellationToken cancellationToken);

    /// <summary>Applies every migration the database is missing.</summary>
    Task ApplyAsync(CancellationToken cancellationToken);

    /// <summary>
    /// The name of the computer the server runs on, as the server itself reports it. Compared with
    /// this computer's name to learn whether a connection from here is a local one (ADR 0057).
    /// </summary>
    Task<string> HostNameAsync(CancellationToken cancellationToken);

    /// <summary>Gives the account a login and the two data roles, and nothing else (ADR 0013).</summary>
    Task GrantDataAccessAsync(string account, CancellationToken cancellationToken);

    /// <summary>
    /// Takes back what <see cref="GrantDataAccessAsync"/> gave: the account's database user and, with
    /// it, its role memberships. The server login stays (other databases may use it).
    /// </summary>
    Task WithdrawDataAccessAsync(string account, CancellationToken cancellationToken);
}
