using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Validation;

namespace TameMyCerts.Acme.Server.Administration;

/// <summary>
/// Runs <see cref="DomainNameServerCheck"/> when the ACME Server starts and again whenever the
/// Validation settings are reloaded and accepted, so that a range that excludes the domain's own
/// name servers is reported before any <c>dns-01</c> Validation fails on it (ADR 0009).
/// </summary>
/// <remarks>
/// <para>
/// The check asks DNS, so neither the start nor the reload waits for it: each one starts a check and
/// moves on, and the check serialises itself and coalesces the reloads that arrive while one is
/// running. Stopping the application cancels whatever check is still running.
/// </para>
/// <para>
/// The check is resolved when the service starts, not when it is constructed: the host constructs
/// every hosted service before it validates the settings, and the check reads the Validation
/// settings as it is built, so building it first would throw past the startup refusal that reports
/// a refused setting (<see cref="Hosting.StartupRefusal"/>).
/// </para>
/// </remarks>
public sealed class DomainNameServerCheckHostedService(
    IServiceProvider services,
    IOptionsMonitor<ValidationOptions> options,
    IHostApplicationLifetime lifetime) : IHostedService
{
    private IDisposable? _subscription;

    /// <inheritdoc/>
    public Task StartAsync(CancellationToken cancellationToken)
    {
        DomainNameServerCheck check = services.GetRequiredService<DomainNameServerCheck>();
        _subscription = options.OnChange((_, _) => Start(check));
        Start(check);

        return Task.CompletedTask;
    }

    /// <inheritdoc/>
    public Task StopAsync(CancellationToken cancellationToken)
    {
        _subscription?.Dispose();

        return Task.CompletedTask;
    }

    // The check never throws, so the task needs no observer.
    private void Start(DomainNameServerCheck check) => _ = check.CheckAsync(lifetime.ApplicationStopping);
}
