using System.Security.Principal;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Deployment;
using TameMyCerts.Acme.Server.Composition;
using TameMyCerts.Acme.Server.Logging;

namespace TameMyCerts.Acme.Server.Tests.Composition;

/// <summary>
/// The settings the installer hands the deployment tool reach the options the ACME Server binds.
/// The deployment tool writes them under configuration keys of its own, and the ACME Server reads
/// them through its options classes; the two sides are tested apart, so only this test notices
/// when a key is renamed on one side and not the other.
/// </summary>
public sealed class DeploymentSettingsContractTests : IDisposable
{
    private const string BaseUrl = "https://acme.contoso.com/";
    private const string ConnectionString = "Server=(local);Database=TameMyCertsAcme;Integrated Security=true;Encrypt=true";

    private readonly string _directory = Path.Combine(Path.GetTempPath(), "tamemycerts-acme-tests", "deployment-settings-" + Guid.NewGuid().ToString("N"));

    public DeploymentSettingsContractTests() => Directory.CreateDirectory(_directory);

    public void Dispose()
    {
        if (Directory.Exists(_directory))
        {
            Directory.Delete(_directory, recursive: true);
        }
    }

    [Fact]
    public async Task The_settings_the_deployment_tool_writes_are_the_ones_the_ACME_Server_binds()
    {
        string settings = Path.Combine(_directory, SettingsFile.FileName);
        string logDirectory = Path.Combine(_directory, "Logs");
        DeploymentRunner runner = new(
            _ => throw new InvalidOperationException("Writing the settings needs no database."),
            () => null,
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            _directory,
            TextWriter.Null);

        int exitCode = await runner.RunAsync(
            [
                DeploymentRunner.WriteSettingsVerb,
                "--path", settings,
                "--base-url", BaseUrl,
                "--connection-string", ConnectionString,
                "--log-directory", logDirectory,
            ],
            TestContext.Current.CancellationToken);

        Assert.Equal(DeploymentRunner.Succeeded, exitCode);

        // Read the way the ACME Server reads it: a JSON settings file behind the source that keeps
        // its last good reading, bound by the composition root and by the Diagnostic Log.
        ConfigurationBuilder builder = new();
        builder.AddJsonFile(settings, optional: false, reloadOnChange: false);
        builder.KeepLastGoodSettingsFiles();
        IConfigurationRoot configuration = builder.Build();
        ServiceCollection services = new();
        services.AddAcmeServer(configuration);
        services.AddLogging(logging => logging.AddDiagnosticLog(configuration));
        await using ServiceProvider provider = services.BuildServiceProvider();

        AcmeServerOptions server = provider.GetRequiredService<IOptions<AcmeServerOptions>>().Value;
        DiagnosticLogOptions diagnosticLog = provider.GetRequiredService<IOptions<DiagnosticLogOptions>>().Value;

        Assert.Equal(BaseUrl, server.BaseUrl);
        Assert.Equal(ConnectionString, server.ConnectionString);
        Assert.Equal(logDirectory, diagnosticLog.Directory);
    }
}
