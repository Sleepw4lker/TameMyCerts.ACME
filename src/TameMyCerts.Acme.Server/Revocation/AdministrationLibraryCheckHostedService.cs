using Microsoft.Extensions.Options;

namespace TameMyCerts.Acme.Server.Revocation;

/// <summary>
/// Runs <see cref="AdministrationLibraryCheck"/> when the ACME Server starts, and again whenever the
/// revocation settings are reloaded and accepted, so that a host where the AD CS administration
/// library cannot be loaded is reported the same way whether revocation was enabled at the start
/// or by an edit of the settings file (ADR 0015).
/// </summary>
/// <remarks>
/// The start waits for the check, which connects to nothing, so that the first request already
/// finds the condition known; it never fails the start. A reload starts a check and moves on, and
/// the check serialises itself and coalesces the reloads that arrive while one is running.
/// </remarks>
public sealed class AdministrationLibraryCheckHostedService(
    AdministrationLibraryCheck check,
    IOptionsMonitor<RevocationOptions> revocation) : IHostedService
{
    private IDisposable? _subscription;

    /// <inheritdoc/>
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        // Uncancelled, the check never throws, so the task needs no observer.
        _subscription = revocation.OnChange((_, _) => _ = check.CheckAsync(CancellationToken.None));

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        await check.CheckAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc/>
    public Task StopAsync(CancellationToken cancellationToken)
    {
        _subscription?.Dispose();

        return Task.CompletedTask;
    }
}
