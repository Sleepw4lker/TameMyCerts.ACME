using TameMyCerts.Acme.DirectoryServices.Discovery;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Server.Auditing;

namespace TameMyCerts.Acme.Server.Hosting;

/// <summary>
/// Reads Active Directory once before the ACME Server accepts its first request.
/// </summary>
/// <remarks>
/// The discovery cycle refreshes discovery afterwards, but its first run is a cycle interval
/// away, and a client arriving before it would be refused for a view that was simply not read yet.
/// A domain controller outage at startup is not a startup failure: the catalog logs it and starts
/// empty, the directory is refused as offering no Profile until the next refresh heals it, and
/// nothing about the view fails the host (ADR 0055). A domain controller that accepts the
/// connection and does not answer holds the start for no longer than the read's deadline
/// (<see cref="DiscoveredCertificationAuthorityCatalog.ReadDeadline"/>), after which it is that
/// same outage. What the first read finds Servable is audited under the startup correlation
/// identifier, the same as the start event itself.
/// </remarks>
public sealed class DiscoveryStartupHostedService(
    DiscoveredCertificationAuthorityCatalog catalog,
    CorrelationContext correlation) : IHostedService
{
    /// <summary>Runs the first discovery refresh under the startup correlation identifier.</summary>
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        using (correlation.Begin(ServiceLifecycleAuditor.StartupCorrelationId))
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await catalog.RefreshAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    /// <inheritdoc/>
    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
