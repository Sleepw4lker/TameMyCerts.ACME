namespace TameMyCerts.Acme.Domain.Tests.Fakes;

/// <summary>
/// A clock that can be set to any time, backwards included: a host's clock set back by a snapshot
/// restore or by hand, which <c>FakeTimeProvider</c> refuses to stand in for.
/// </summary>
/// <remarks>
/// Its timestamp is monotonic, as the host's is: it moves on with every forward setting of
/// <see cref="Now"/> and stands still when the clock is set back. <c>FakeTimeProvider</c> derives
/// its timestamp from its wall clock, so a set-back there makes every elapsed time negative.
/// </remarks>
internal sealed class SettableClock(DateTimeOffset now) : TimeProvider
{
    private DateTimeOffset _now = now;
    private long _elapsedTicks;

    /// <summary>
    /// The time the clock reads. Setting it forward moves the timestamp on by as much; setting it
    /// back leaves the timestamp where it is.
    /// </summary>
    public DateTimeOffset Now
    {
        get => _now;
        set
        {
            if (value > _now)
            {
                _elapsedTicks += (value - _now).Ticks;
            }

            _now = value;
        }
    }

    public override long TimestampFrequency => TimeSpan.TicksPerSecond;

    public override DateTimeOffset GetUtcNow() => Now;

    public override long GetTimestamp() => _elapsedTicks;
}
