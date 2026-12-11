using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Server.Auditing;

namespace TameMyCerts.Acme.Server.Health;

/// <summary>
/// Reads the audit channel's occupancy every <see cref="Interval"/>, and writes Admin Event 6529
/// while it is under Wrap Pressure, 6530 once it is not (ADR 0009). The Readiness Report reads the
/// same occupancy when asked; this is what tells someone who is not asking.
/// </summary>
/// <remarks>
/// The read is a local query that stops at the channel's first record. One that fails throws, and
/// the background cycle reports the unit under <c>backgroundWork</c> once it keeps failing; the
/// condition stays as it was meanwhile.
/// </remarks>
public sealed class AuditChannelWrapWorkUnit(
    IAuditChannelRegistration channel,
    AdminConditionTrackers conditions,
    IOptionsMonitor<HealthOptions> options,
    CorrelationContext correlation,
    TimeProvider clock) : IBackgroundWorkUnit
{
    /// <summary>The condition's key.</summary>
    public const string Condition = nameof(AdminEvents.AuditChannelWrapPressure);

    /// <summary>How often the occupancy is read. A channel fills over days; a few minutes is prompt enough.</summary>
    public static readonly TimeSpan Interval = TimeSpan.FromMinutes(5);

    private readonly AdminConditionTracker _conditions = conditions.Track(AdminConditionPolicy.ClearOnAbsence, StringComparer.Ordinal, AdminEvents.AuditChannelWrapPressure);
    private DateTimeOffset? _lastReadAt;

    /// <inheritdoc/>
    public string Name => "Audit channel Wrap Pressure";

    /// <inheritdoc/>
    public Task<BackgroundWorkUnitRun> RunAsync(CancellationToken cancellationToken)
    {
        DateTimeOffset now = clock.GetUtcNow();

        if (!WorkSchedule.IsDue(_lastReadAt, now, Interval))
        {
            return Task.FromResult(BackgroundWorkUnitRun.NotDue);
        }

        _lastReadAt = now;
        TimeSpan minimum = options.CurrentValue.AuditChannelMinimumRetention;
        AuditChannelOccupancy occupancy = channel.InspectOccupancy();
        TimeSpan? retention = now - occupancy.OldestEventWrittenAt;

        string correlationId = correlation.Current;
        AdminConditionEvent cleared = new(AdminEvents.AuditChannelWrapPressureCleared, correlationId, [], []);

        if (retention is TimeSpan reach && occupancy.IsUnderWrapPressure(reach, minimum))
        {
            _conditions.Present(
                new AdminConditionFact(Condition) { Since = now },
                _ => new AdminConditionEvent(
                    AdminEvents.AuditChannelWrapPressure,
                    correlationId,
                    [],
                    [
                        AdminFieldValues.Number(occupancy.UsedBytes),
                        AdminFieldValues.Number(occupancy.MaximumBytes),
                        AdminFieldValues.Seconds(reach),
                        AdminFieldValues.Seconds(minimum),
                    ]),
                _ => cleared);
        }
        else
        {
            _conditions.Absent(Condition, _ => cleared);
        }

        return Task.FromResult(BackgroundWorkUnitRun.Ran);
    }
}
