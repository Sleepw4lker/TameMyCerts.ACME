using System.Security.Principal;
using TameMyCerts.Acme.Domain.Configuration;
using TameMyCerts.Acme.Persistence.Schema;
using TameMyCerts.Acme.Persistence.SqlServer;

namespace TameMyCerts.Acme.Deployment;

/// <summary>
/// The deployment tool: the steps an installer cannot take with the Windows Installer alone, each
/// behind a verb, and each one an administrator can run again by hand.
/// </summary>
/// <remarks>
/// <para>
/// ADR 0029: the database is created and migrated at install time under the installing
/// administrator's credentials. That is why these steps are a program of their own rather than
/// something the ACME Server does when it starts — the identity it runs as holds data access only
/// — and why the verbs are documented: repairing a half-finished deployment means running one of
/// them, and an administrator should not have to reinstall to do it.
/// </para>
/// <para>
/// Every verb is safe to run again. An upgrade runs all of them against a machine where the first
/// install already did.
/// </para>
/// </remarks>
public sealed class DeploymentRunner(
    Func<string, IDatabaseDeploymentTarget> databases,
    Func<string?> computerDomain,
    SecurityIdentifier logDirectoryOwner,
    string programData,
    TextWriter output)
{
    /// <summary>The verb the ACME Server's own refusal message names, so that the two cannot drift.</summary>
    public const string ProvisionDatabaseVerb = DatabaseSchemaState.ProvisioningVerb;

    /// <summary>Gives the Enrollment Identity a login and data access to the database, and nothing more.</summary>
    public const string GrantDataAccessVerb = "grant-data-access";

    /// <summary>Creates the Diagnostic Log's directory and lets the Enrollment Identity write to it.</summary>
    public const string PrepareLogDirectoryVerb = "prepare-log-directory";

    /// <summary>Takes back the data access an installation granted: the database users, not the server login.</summary>
    public const string WithdrawDataAccessVerb = "withdraw-data-access";

    /// <summary>Takes back the write entry an installation gave on the Diagnostic Log directory.</summary>
    public const string WithdrawLogDirectoryAccessVerb = "withdraw-log-directory-access";

    /// <summary>Writes the deployment's settings file from the options the installer passes.</summary>
    public const string WriteSettingsVerb = "write-settings";

    /// <summary>The step did what it was asked.</summary>
    public const int Succeeded = 0;

    /// <summary>
    /// The step did not do what was asked: a refused downgrade, or a failure. One code for both,
    /// because the installer only asks whether to carry on, and the reason is in the output.
    /// </summary>
    public const int Failed = 1;

    /// <summary>The command line was wrong. A different code, because the answer is different.</summary>
    public const int Misused = 2;

    /// <summary>The connection string to reach the database with, or to write into the settings file.</summary>
    public const string ConnectionStringOption = "--connection-string";

    /// <summary>The account a verb grants or withdraws access for.</summary>
    public const string AccountOption = "--account";

    /// <summary>The application pool's virtual account, granted and withdrawn beside <see cref="AccountOption"/>.</summary>
    public const string VirtualAccountOption = "--virtual-account";

    /// <summary>The directory or the settings file a verb works on. A path, normalized when read.</summary>
    public const string PathOption = "--path";

    /// <summary>The settings file a connection string is read from when none is given. A path, normalized when read.</summary>
    public const string SettingsOption = "--settings";

    /// <summary>The canonical base URL to write into the settings file.</summary>
    public const string BaseUrlOption = "--base-url";

    /// <summary>The Diagnostic Log's directory to write into the settings file. A path, normalized when read.</summary>
    public const string LogDirectoryOption = "--log-directory";

    private static readonly string s_usage = string.Join(
        Environment.NewLine,
        "",
        "Usage:",
        $"  {ProvisionDatabaseVerb}    [{ConnectionStringOption} <connection string>] [{SettingsOption} <file>]",
        $"  {GrantDataAccessVerb}     [{ConnectionStringOption} <connection string>] [{SettingsOption} <file>]",
        $"                          {AccountOption} <DOMAIN\\name> [{VirtualAccountOption} <IIS APPPOOL\\pool>]",
        $"  {PrepareLogDirectoryVerb} {PathOption} <directory> {AccountOption} <DOMAIN\\name>",
        $"  {WithdrawDataAccessVerb}  [{ConnectionStringOption} <connection string>] [{SettingsOption} <file>]",
        $"                          {AccountOption} <DOMAIN\\name> [{VirtualAccountOption} <IIS APPPOOL\\pool>]",
        $"  {WithdrawLogDirectoryAccessVerb} {PathOption} <directory> {AccountOption} <DOMAIN\\name>",
        $"  {WriteSettingsVerb}        {PathOption} <file> [{BaseUrlOption} <url>] [{ConnectionStringOption} <connection string>]",
        $"                          [{LogDirectoryOption} <directory>]");

    /// <summary>Runs the verb the command line names and reports how it went as an exit code.</summary>
    /// <param name="arguments">The command line, verb first.</param>
    /// <param name="cancellationToken">Cancels the step.</param>
    /// <returns>
    /// <see cref="Succeeded"/>, <see cref="Failed"/>, or <see cref="Misused"/> after the usage text is written.
    /// </returns>
    public async Task<int> RunAsync(string[] arguments, CancellationToken cancellationToken)
    {
        try
        {
            var command = DeploymentCommand.Parse(arguments);

            // Stryker disable once Boolean : ConfigureAwait(true) is equivalent without a synchronization context
            return await RunAsync(command, cancellationToken).ConfigureAwait(false) ? Succeeded : Failed;
        }
        catch (DeploymentUsageException usage)
        {
            output.WriteLine(usage.Message);
            output.WriteLine(s_usage);

            return Misused;
        }
    }

    // Stryker disable once Boolean : ConfigureAwait(true) is equivalent without a synchronization context
    private async Task<bool> RunAsync(DeploymentCommand command, CancellationToken cancellationToken) =>
        command.Verb switch
        {
            ProvisionDatabaseVerb => await DatabaseProvisioning
                .ProvisionAsync(Database(command), output, cancellationToken)
                .ConfigureAwait(false),

            GrantDataAccessVerb => await DatabaseProvisioning
                .GrantDataAccessAsync(
                    Database(command),
                    command.Required(AccountOption),
                    command.Optional(VirtualAccountOption, string.Empty),
                    Environment.MachineName,
                    computerDomain(),
                    output,
                    cancellationToken)
                .ConfigureAwait(false),

            PrepareLogDirectoryVerb => PrepareLogDirectory(command),

            WithdrawDataAccessVerb => await WithdrawDataAccessAsync(command, cancellationToken).ConfigureAwait(false),

            WithdrawLogDirectoryAccessVerb => WithdrawLogDirectoryAccess(command),

            WriteSettingsVerb => WriteSettings(command),

            _ => throw new DeploymentUsageException($"'{command.Verb}' is not one of this tool's verbs."),
        };

    private IDatabaseDeploymentTarget Database(DeploymentCommand command) => databases(ConnectionString(command));

    /// <summary>
    /// The connection string the command line gives, or else the one the settings file already
    /// holds. A repair and an upgrade are not given it again: the settings file is the single copy
    /// of it, and a second one stored beside the installation would drift from it.
    /// </summary>
    private string ConnectionString(DeploymentCommand command)
    {
        string given = command.Optional(ConnectionStringOption, string.Empty);

        if (given.Length > 0)
        {
            return given;
        }

        // Stryker disable once String : an absent option reads as a file that does not exist, which is the same as none
        string settings = command.Optional(SettingsOption, string.Empty);

        // Stryker disable once Equality: an empty path names no file, so SettingsFile.Find finds nothing in it either way
        if (settings.Length > 0 && SettingsFile.Find(settings, DeploymentSettings.ConnectionStringKey) is { } kept)
        {
            output.WriteLine($"Using the connection string in {settings}.");

            return kept;
        }

        throw new DeploymentUsageException(
            $"{command.Verb} needs {ConnectionStringOption}, or {SettingsOption} naming a settings file that holds one.");
    }

    private bool PrepareLogDirectory(DeploymentCommand command) =>
        DiagnosticLogDirectory.Prepare(
            command.Required(PathOption), command.Required(AccountOption), logDirectoryOwner, programData, output);

    private async Task<bool> WithdrawDataAccessAsync(DeploymentCommand command, CancellationToken cancellationToken)
    {
        string account = command.Required(AccountOption);
        string virtualAccount = command.Optional(VirtualAccountOption, string.Empty);
        IDatabaseDeploymentTarget database;

        try
        {
            database = Database(command);
        }
        catch (Exception unusable) when (unusable is not OperationCanceledException)
        {
            // Best effort (an uninstall goes on): without a database to reach, say what is left.
            output.WriteLine(
                "Warning: could not reach the database to withdraw the data access of " +
                $"{string.Join(" and ", new[] { account, virtualAccount }.Where(name => name.Length > 0))}: " +
                $"{unusable.Message} Their database users were left in place. " +
                "Drop them by hand when the ACME Server is no longer to use the database.");

            return false;
        }

        // Stryker disable once Boolean : ConfigureAwait(true) is equivalent without a synchronization context
        return await DatabaseProvisioning
            .WithdrawDataAccessAsync(
                database, account, virtualAccount, Environment.MachineName, computerDomain(), output, cancellationToken)
            .ConfigureAwait(false);
    }

    private bool WithdrawLogDirectoryAccess(DeploymentCommand command) =>
        DiagnosticLogDirectory.Withdraw(command.Required(PathOption), command.Required(AccountOption), programData, output);

    private bool WriteSettings(DeploymentCommand command)
    {
        string path = command.Required(PathOption);

        Dictionary<string, string> values = new(StringComparer.Ordinal);
        AddIfGiven(values, command, BaseUrlOption, DeploymentSettings.BaseUrlKey);
        AddIfGiven(values, command, ConnectionStringOption, DeploymentSettings.ConnectionStringKey);
        AddIfGiven(values, command, LogDirectoryOption, DeploymentSettings.DiagnosticLogDirectoryKey);

        if (values.Count == 0)
        {
            throw new DeploymentUsageException($"{WriteSettingsVerb} needs at least one setting to write.");
        }

        // Only here, and not in the database verbs: this is the connection string the ACME Server
        // keeps and connects with (ADR 0035). An administrator may still provision by hand with a
        // SQL login of their own, which is used once and stored nowhere.
        if (values.TryGetValue(DeploymentSettings.ConnectionStringKey, out string? connectionString)
            && SqlServerConnectionString.Refusal(connectionString) is { } refusal)
        {
            throw new DeploymentUsageException(refusal);
        }

        SettingsFile.Write(path, values, output);

        return true;
    }

    /// <summary>Records the setting under its configuration path, unless the installer left it out.</summary>
    private static void AddIfGiven(Dictionary<string, string> values, DeploymentCommand command, string option, string key)
    {
        string value = command.Optional(option, string.Empty);

        if (value.Length > 0)
        {
            values[key] = value;
        }
    }
}
