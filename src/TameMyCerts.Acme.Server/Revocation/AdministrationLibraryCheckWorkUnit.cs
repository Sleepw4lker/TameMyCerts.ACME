using TameMyCerts.Acme.Domain.BackgroundWork;

namespace TameMyCerts.Acme.Server.Revocation;

/// <summary>
/// Repeats <see cref="AdministrationLibraryCheck"/> from the background cycle while revocation is
/// enabled and the AD CS administration library has not loaded, so that a library that comes back
/// clears Admin Event 6393 without a restart, and a condition that persists is reported to the flood
/// control often enough for it to be written again after its repeat interval (ADR 0009).
/// </summary>
/// <remarks>
/// Loading the library connects to nothing, so it is tried every cycle while it fails. Once it has
/// loaded, and while revocation is off, the unit has nothing to do; the start and every reload of
/// the revocation settings still run the check at once.
/// </remarks>
public sealed class AdministrationLibraryCheckWorkUnit(AdministrationLibraryCheck check) : IBackgroundWorkUnit
{
    /// <inheritdoc/>
    public string Name => "Administration library check";

    /// <inheritdoc/>
    public async Task<BackgroundWorkUnitRun> RunAsync(CancellationToken cancellationToken)
    {
        if (!check.IsDue)
        {
            return BackgroundWorkUnitRun.NotDue;
        }

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        await check.CheckAsync(cancellationToken).ConfigureAwait(false);

        return BackgroundWorkUnitRun.Ran;
    }
}
