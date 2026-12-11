using Microsoft.Extensions.Hosting;

namespace TameMyCerts.Acme.Server.Tests.Harness;

/// <summary>
/// Stands in for the installer: puts the schema in the test's database before the ACME Server's own
/// startup checks look for it.
/// </summary>
/// <remarks>
/// Registered first of all the hosted services, which is the only place early enough. The deferred
/// host the test server builds has no service provider of the application's until the entry point
/// has run, so the harness cannot do this around the host; and the web host's pipeline — where a
/// startup filter would run — is built after every hosted service the ACME Server registers.
/// Being a hosted service that runs first is also what it is in a deployment: the installer
/// creates and migrates the database, and the site starts afterwards (ADR 0029).
/// </remarks>
internal sealed class SchemaCreatingHostedService(AcmeServerHarness harness, IServiceProvider services) : IHostedService
{
    public Task StartAsync(CancellationToken cancellationToken)
    {
        harness.CreateSchema(services);

        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
