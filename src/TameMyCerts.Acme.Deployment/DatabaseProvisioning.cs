using TameMyCerts.Acme.Persistence.Schema;
using TameMyCerts.Acme.Persistence.SqlServer;

namespace TameMyCerts.Acme.Deployment;

/// <summary>
/// Brings a database to the schema this build was made for, and grants the Enrollment Identity its
/// data access (ADR 0029).
/// </summary>
/// <remarks>
/// Every decision the installer's database step takes is here, above the port, so that all of them
/// are covered: whether the database has to be created, whether what it carries is a downgrade, and
/// whether there is anything left to apply. The step is run again on every upgrade and is a no-op
/// when there is nothing to do, because an installer that only works once is an installer nobody
/// can repair a machine with.
/// </remarks>
public static class DatabaseProvisioning
{
    /// <summary>Creates the database if it is absent, then migrates it, refusing a downgrade.</summary>
    public static async Task<bool> ProvisionAsync(
        IDatabaseDeploymentTarget target,
        TextWriter output,
        CancellationToken cancellationToken)
    {
        // Stryker disable once Boolean : no synchronization context here, so ConfigureAwait(true) is equivalent
        bool exists = await target.ExistsAsync(cancellationToken).ConfigureAwait(false);

        if (exists)
        {
            output.WriteLine($"The database {target.DatabaseName} is already there.");
        }
        else
        {
            output.WriteLine($"Creating the database {target.DatabaseName}.");
            // Stryker disable once Boolean : ConfigureAwait(true) is equivalent without a synchronization context
            await target.CreateAsync(cancellationToken).ConfigureAwait(false);
        }

        // Stryker disable once Boolean : ConfigureAwait(true) is equivalent without a synchronization context
        DatabaseSchemaState state = await target.InspectAsync(cancellationToken).ConfigureAwait(false);

        // A database made by a later version is the one thing this step must not touch. Migrating
        // forwards over it is impossible and migrating backwards is not what a downgrade is: the
        // way back is the backup taken before the upgrade that made it.
        if (state.Standing is DatabaseSchemaStanding.Ahead)
        {
            output.WriteLine(state.Describe());

            return false;
        }

        if (state.IsCurrent)
        {
            output.WriteLine($"Its schema is already the one these binaries were built for: {state.Applied.Count} migrations.");

            return true;
        }

        output.WriteLine($"Applying {state.Missing.Count} migrations, the first being {state.Missing[0]}.");
        // Stryker disable once Boolean : ConfigureAwait(true) is equivalent without a synchronization context
        await target.ApplyAsync(cancellationToken).ConfigureAwait(false);
        output.WriteLine("The schema is now the one these binaries were built for.");

        return true;
    }

    /// <summary>
    /// Gives the Enrollment Identity the login and the two data roles the ACME Server runs on, under
    /// the name its connections will arrive from (ADR 0057).
    /// </summary>
    /// <remarks>
    /// <para>
    /// The Application Pool Identity has two names: over the network it is the machine account, and
    /// on its own host it is the application pool's virtual account. Which one SQL Server sees
    /// depends on where SQL Server runs, and the server itself is asked, so that a connection string
    /// saying <c>(local)</c>, <c>.</c>, <c>localhost</c> or the host's own name all come out the
    /// same. A gMSA or domain user is one name everywhere, and the question is not asked for one.
    /// </para>
    /// <para>
    /// The installer names the machine account without a domain (<c>HOST$</c>), because it cannot
    /// know the computer's: the installation's environment names the domain of whoever started it,
    /// which is another domain whenever an administrator from elsewhere, or a local account,
    /// installs. The domain is the one this computer is joined to, as the operating system reports
    /// it. A name that already carries a domain is granted as given. A computer that is joined to
    /// no domain has no machine account to grant, and the step says so rather than guess one.
    /// </para>
    /// </remarks>
    /// <param name="target">The database, reached as the installing administrator.</param>
    /// <param name="account">
    /// The name the Enrollment Identity has over the network; <c>HOST$</c> for this computer's
    /// machine account, which is qualified with the domain the computer is joined to.
    /// </param>
    /// <param name="virtualAccount">
    /// The name it has on this host, where that is a different name; empty where it is not.
    /// </param>
    /// <param name="thisHost">The name of the computer the ACME Server is being installed on.</param>
    /// <param name="computerDomain">
    /// The NetBIOS name of the domain this computer is joined to; <see langword="null"/> where it is
    /// joined to none.
    /// </param>
    /// <param name="output">Where the step says what it did.</param>
    /// <param name="cancellationToken">Cancels the step.</param>
    public static async Task<bool> GrantDataAccessAsync(
        IDatabaseDeploymentTarget target,
        string account,
        string virtualAccount,
        string thisHost,
        string? computerDomain,
        TextWriter output,
        CancellationToken cancellationToken)
    {
        bool isMachineAccount = IsMachineAccount(account, thisHost);

        account = QualifiedMachineAccount(account, thisHost, computerDomain);

        string granted = account;

        if (virtualAccount.Length > 0)
        {
            // Stryker disable once Boolean : ConfigureAwait(true) is equivalent without a synchronization context
            string serverHost = await target.HostNameAsync(cancellationToken).ConfigureAwait(false);

            if (string.Equals(serverHost, thisHost, StringComparison.OrdinalIgnoreCase))
            {
                output.WriteLine(
                    $"SQL Server runs on this host, {serverHost}, so the ACME Server's connections arrive from " +
                    $"{virtualAccount} rather than {account}.");
                granted = virtualAccount;
            }
            else
            {
                output.WriteLine(
                    $"SQL Server runs on {serverHost}, so the ACME Server's connections arrive from {account}.");
            }
        }

        if (isMachineAccount && computerDomain is null && granted == account)
        {
            output.WriteLine(
                "This computer is not joined to a domain, so it has no machine account for SQL Server to " +
                "recognise the ACME Server's connections by. Join the computer to a domain, or give " +
                "DATAACCESSACCOUNT (or ENROLLMENTACCOUNT) the account to grant.");

            return false;
        }

        // Stryker disable once Boolean : ConfigureAwait(true) is equivalent without a synchronization context
        await target.GrantDataAccessAsync(granted, cancellationToken).ConfigureAwait(false);

        output.WriteLine(
            $"{granted} may now read and write the data in {target.DatabaseName}, through the roles " +
            $"{SqlServerDataAccessDefinition.ReaderRole} and {SqlServerDataAccessDefinition.WriterRole}. It holds nothing over the schema: a later " +
            "upgrade migrates the database under the installing administrator's credentials, not the ACME " +
            "Server's identity.");

        return true;
    }

    /// <summary>
    /// Takes back the data access an installation granted: the database user of each name it granted
    /// (the Enrollment Identity's, and the application pool's virtual account where that was granted
    /// instead), and so its role memberships. The server login stays, because it is server-wide and
    /// other databases may use it. Best effort: a name that cannot be withdrawn is reported and
    /// left, and the others are still tried.
    /// </summary>
    /// <remarks>
    /// Both names are tried because the installation chose between them by asking the server where it
    /// runs, and the uninstall has no need to ask again: a user that is not there is skipped. The
    /// machine account is qualified as <see cref="GrantDataAccessAsync"/> qualifies it, and a computer
    /// joined to no domain had no machine account granted.
    /// </remarks>
    /// <param name="target">The database, reached as the uninstalling administrator.</param>
    /// <param name="account">The name the installation remembered as granted over the network.</param>
    /// <param name="virtualAccount">The name it remembered as granted on this host; empty where none.</param>
    /// <param name="thisHost">The name of the computer the ACME Server is being removed from.</param>
    /// <param name="computerDomain">The domain this computer is joined to, or <see langword="null"/>.</param>
    /// <param name="output">Where the step says what it did and what it left.</param>
    /// <param name="cancellationToken">Cancels the step.</param>
    /// <returns><see langword="true"/> when nothing the installation granted is left in the database.</returns>
    public static async Task<bool> WithdrawDataAccessAsync(
        IDatabaseDeploymentTarget target,
        string account,
        string virtualAccount,
        string thisHost,
        string? computerDomain,
        TextWriter output,
        CancellationToken cancellationToken)
    {
        List<string> names = [];

        foreach (string remembered in (string[])[account, virtualAccount])
        {
            if (remembered.Length == 0)
            {
                continue;
            }

            if (IsMachineAccount(remembered, thisHost)
                && computerDomain is null)
            {
                continue;
            }

            names.Add(QualifiedMachineAccount(remembered, thisHost, computerDomain));
        }

        try
        {
            // Stryker disable once Boolean : no synchronization context here, so ConfigureAwait(true) is equivalent
            bool exists = await target.ExistsAsync(cancellationToken).ConfigureAwait(false);

            if (!exists)
            {
                output.WriteLine($"The database {target.DatabaseName} is not there, so there is no data access to withdraw.");

                return true;
            }
        }
        catch (Exception unreachable) when (unreachable is not OperationCanceledException)
        {
            foreach (string name in names)
            {
                Warn(output, name, target, unreachable);
            }

            return false;
        }

        bool withdrawn = true;

        foreach (string name in names)
        {
            try
            {
                // Stryker disable once Boolean : ConfigureAwait(true) is equivalent without a synchronization context
                await target.WithdrawDataAccessAsync(name, cancellationToken).ConfigureAwait(false);
                output.WriteLine($"{name} no longer has a user in {target.DatabaseName}, nor the roles it held through it.");
            }
            catch (Exception refused) when (refused is not OperationCanceledException)
            {
                Warn(output, name, target, refused);
                withdrawn = false;
            }
        }

        return withdrawn;
    }

    /// <summary>The machine account with the domain this computer is joined to; any other name as given.</summary>
    private static string QualifiedMachineAccount(string account, string thisHost, string? computerDomain) =>
        computerDomain is not null && IsMachineAccount(account, thisHost)
            ? $@"{computerDomain}\{account}"
            : account;

    /// <summary>
    /// Whether <paramref name="account"/> names this computer's machine account. Granting and withdrawing ask the
    /// same question, so an uninstall removes the user an install created for it.
    /// </summary>
    private static bool IsMachineAccount(string account, string thisHost) =>
        string.Equals(account, thisHost + "$", StringComparison.OrdinalIgnoreCase);

    private static void Warn(TextWriter output, string name, IDatabaseDeploymentTarget target, Exception reason) =>
        output.WriteLine(
            $"Warning: could not withdraw the data access of {name} from {target.DatabaseName}: {reason.Message} " +
            $"Its database user, and the roles {SqlServerDataAccessDefinition.ReaderRole} and " +
            $"{SqlServerDataAccessDefinition.WriterRole} it holds through it, were left in place. " +
            "Drop the user by hand when the ACME Server is no longer to use the database.");
}
