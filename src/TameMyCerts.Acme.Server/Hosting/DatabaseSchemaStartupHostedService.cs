namespace TameMyCerts.Acme.Server.Hosting;

/// <summary>
/// Refuses to start against a database whose schema is not the one these binaries were built for.
/// </summary>
/// <remarks>
/// The check and its reasons are <see cref="DatabaseSchemaCheck"/>'s (ADR 0029). A database that
/// cannot be reached at startup does not stop the start; <see cref="DatabaseSchemaWorkUnit"/> asks
/// it again every background cycle until it answers.
/// </remarks>
public sealed class DatabaseSchemaStartupHostedService(DatabaseSchemaCheck check) : IHostedService
{
    /// <inheritdoc/>
    /// <exception cref="InvalidOperationException">
    /// The database carries a schema other than the one these binaries were built for.
    /// </exception>
    public Task StartAsync(CancellationToken cancellationToken) => check.CheckAtStartupAsync(cancellationToken);

    /// <inheritdoc/>
    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
