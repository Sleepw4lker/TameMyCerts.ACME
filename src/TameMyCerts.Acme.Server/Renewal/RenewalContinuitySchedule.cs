using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Domain.Renewal;

namespace TameMyCerts.Acme.Server.Renewal;

/// <summary>
/// When the certificates not renewed were last evaluated on this node, so that the background
/// cycle, which runs every few minutes, evaluates them at its first run after the start and then
/// once every <see cref="RenewalContinuity.EvaluationInterval"/>. In memory: what was written is
/// kept on the Issuance Records, so an evaluation after a restart writes nothing twice.
/// </summary>
public sealed class RenewalContinuitySchedule
{
    private readonly Lock _lock = new();
    private DateTimeOffset? _evaluatedAt;

    /// <summary>Whether an evaluation is due at <paramref name="now"/>: none has completed yet, the last is a day old, or the clock has been set back behind it.</summary>
    public bool IsDue(DateTimeOffset now)
    {
        lock (_lock)
        {
            return WorkSchedule.IsDue(_evaluatedAt, now, RenewalContinuity.EvaluationInterval);
        }
    }

    /// <summary>Records an evaluation that completed; one that failed is not recorded, so the next cycle tries again.</summary>
    public void Evaluated(DateTimeOffset startedAt)
    {
        lock (_lock)
        {
            _evaluatedAt = startedAt;
        }
    }
}
