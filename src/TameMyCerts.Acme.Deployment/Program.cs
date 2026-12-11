using System.Diagnostics.CodeAnalysis;
using System.Security.Principal;

namespace TameMyCerts.Acme.Deployment;

/// <summary>
/// The deployment tool's entry point: the composition root, and the one place a failure is turned
/// into an exit code the installer checks.
/// </summary>
[ExcludeFromCodeCoverage(Justification = "The composition root; every step it reaches is covered (ADR 0010).")]
internal static class Program
{
    private static async Task<int> Main(string[] arguments)
    {
        DeploymentRunner runner = new(
            connectionString => new SqlServerDeploymentTarget(connectionString),
            ComputerDomain.Find,
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            Console.Out);

        try
        {
            return await runner.RunAsync(arguments, CancellationToken.None);
        }
        catch (Exception exception)
        {
            // The whole exception, not only its message. The installer runs every step of this tool
            // through the WiX quiet-exec action, which puts what it prints in the installer's log,
            // where it is the only account anyone will have of what went wrong on somebody else's
            // machine.
            await Console.Error.WriteLineAsync(exception.ToString());

            return DeploymentRunner.Failed;
        }
    }
}
