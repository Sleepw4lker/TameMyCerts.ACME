using TameMyCerts.Acme.Domain.BackgroundWork;

namespace TameMyCerts.Acme.Server.Issuance;

/// <summary>
/// Measures the calls in flight to every Certification Authority each background cycle, so that a call
/// hung past five minutes raises Admin Event 6060 and its end clears it, not at the next request.
/// </summary>
/// <remarks>
/// The windows of the denials (6062) and of the answers a Servable template should never produce (6064
/// to 6068) are the condition trackers' to end, ticked once a cycle by
/// <see cref="Auditing.AdminConditionTickWorkUnit"/>. The monitor writes through the flood control,
/// which never throws, so neither does this unit.
/// </remarks>
public sealed class CertificationAuthorityAdminEventWorkUnit(CertificationAuthorityHangMonitor hangs) : IBackgroundWorkUnit
{
    /// <inheritdoc/>
    public string Name => "Certification Authority Admin Events";

    /// <inheritdoc/>
    public Task<BackgroundWorkUnitRun> RunAsync(CancellationToken cancellationToken)
    {
        hangs.Measure();

        return Task.FromResult(BackgroundWorkUnitRun.Ran);
    }
}
