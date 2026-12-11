using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.BackgroundWork;

namespace TameMyCerts.Acme.Server.Administration;

/// <summary>
/// Ends every Certification Authority's window of <see cref="ManualCertificateActions"/> that is
/// over, every background cycle, so that the summary of what it held back
/// (<see cref="AdminEvents.CertificatesRequiringManualActionSuppressed"/>) is written when the hour
/// ends rather than whenever the next certificate is reported (ADR 0009).
/// </summary>
/// <remarks>
/// Like every unit that writes an Admin Event, it runs before the flood control's own flush
/// (<see cref="Auditing.AdminEventSuppressionWorkUnit"/>). The flood control never throws, so neither
/// does this unit.
/// </remarks>
public sealed class ManualCertificateActionsWorkUnit(ManualCertificateActions manualActions) : IBackgroundWorkUnit
{
    /// <inheritdoc/>
    public string Name => "Manual certificate action summary";

    /// <inheritdoc/>
    public Task<BackgroundWorkUnitRun> RunAsync(CancellationToken cancellationToken)
    {
        manualActions.FlushSuppressed();

        return Task.FromResult(BackgroundWorkUnitRun.Ran);
    }
}
