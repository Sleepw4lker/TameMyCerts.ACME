using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Server.Hosting;

namespace TameMyCerts.Acme.Server.Tests.Hosting;

/// <summary>
/// The background cycle runs after a random delay of up to one interval, so that the nodes of a farm
/// started together drift apart, and then on its timer, never overlapping itself. Nothing wakes it:
/// a Challenge answered wakes the Validation engine, which is not part of the cycle.
/// </summary>
public sealed class BackgroundCycleSchedulerTests : IDisposable
{
    private const int IntervalSeconds = 30;
    private static TimeSpan Interval => TimeSpan.FromSeconds(IntervalSeconds);

    private readonly FakeTimeProvider _clock = new();
    private readonly FixedDraw _draw = new(0);
    private readonly CancellationTokenSource _stop = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
    private readonly SemaphoreSlim _started = new(0);
    private readonly SemaphoreSlim _gate = new(0);
    private readonly List<DateTimeOffset> _starts = [];
    private int _cycles;
    private int _running;
    private int _overlaps;

    public void Dispose()
    {
        _stop.Dispose();
        _started.Dispose();
        _gate.Dispose();
    }

    private Task Start() =>
        Task.Run(() => new BackgroundCycleScheduler(_clock, _draw).RunAsync(Interval, CycleAsync, _stop.Token), TestContext.Current.CancellationToken);

    // A cycle that reports it has started and then waits to be let go, so that a test decides
    // what happens while it runs.
    private async Task CycleAsync(CancellationToken cancellationToken)
    {
        if (Interlocked.Increment(ref _running) > 1)
        {
            Interlocked.Increment(ref _overlaps);
        }

        Interlocked.Increment(ref _cycles);

        lock (_starts)
        {
            _starts.Add(_clock.GetUtcNow());
        }

        _started.Release();

        try
        {
            await _gate.WaitAsync(cancellationToken);
        }
        finally
        {
            Interlocked.Decrement(ref _running);
        }
    }

    private Task CycleStarted() => _started.WaitAsync(TestContext.Current.CancellationToken);

    private async Task StopAsync(Task scheduler)
    {
        await _stop.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => scheduler);
    }

    [Fact]
    public async Task A_delay_drawn_as_zero_runs_the_first_cycle_at_once_without_a_tick()
    {
        Task scheduler = Start();

        await CycleStarted();
        _gate.Release();

        Assert.Equal(1, _cycles);
        await StopAsync(scheduler);
    }

    [Fact]
    public async Task A_tick_of_the_interval_starts_a_cycle()
    {
        Task scheduler = Start();
        await CycleStarted();
        _gate.Release();

        _clock.Advance(Interval);
        await CycleStarted();
        _gate.Release();

        Assert.Equal(2, _cycles);
        await StopAsync(scheduler);
    }

    [Fact]
    public async Task A_tick_during_a_running_cycle_starts_one_follow_up_and_cycles_never_overlap()
    {
        Task scheduler = Start();
        await CycleStarted();

        _clock.Advance(Interval);
        _gate.Release();

        await CycleStarted();
        _gate.Release();

        await StopAsync(scheduler);
        Assert.Equal(2, _cycles);
        Assert.Equal(0, _overlaps);
    }

    [Fact]
    public async Task The_first_cycle_waits_the_random_delay_drawn_within_the_interval()
    {
        FixedDraw half = new(0.5);

        // Called directly rather than on the thread pool: the delay's timer exists once the call returns.
        Task scheduler = new BackgroundCycleScheduler(_clock, half).RunAsync(Interval, CycleAsync, _stop.Token);

        _clock.Advance(TimeSpan.FromSeconds((IntervalSeconds / 2) - 1));
        Assert.Equal(0, _cycles);

        _clock.Advance(TimeSpan.FromSeconds(1));
        await CycleStarted();
        _gate.Release();

        Assert.Equal(1, _cycles);
        Assert.Equal(1, half.Draws);
        await StopAsync(scheduler);
    }

    [Fact]
    public async Task The_interval_is_counted_from_the_first_cycle_rather_than_from_the_start()
    {
        DateTimeOffset start = _clock.GetUtcNow();

        Task scheduler = new BackgroundCycleScheduler(_clock, new FixedDraw(0.5)).RunAsync(Interval, CycleAsync, _stop.Token);
        _clock.Advance(Interval / 2);
        await CycleStarted();
        _gate.Release();

        _clock.Advance(Interval);
        await CycleStarted();
        _gate.Release();

        // A node's ticks keep the phase its delay gave it: the second cycle is one interval after the first, not at the interval after the start.
        Assert.Equal([start + (Interval / 2), start + (Interval / 2) + Interval], _starts);
        await StopAsync(scheduler);
    }

    /// <summary>A random number generator that draws the same sample every time.</summary>
    private sealed class FixedDraw(double sample) : Random
    {
        public int Draws { get; private set; }

        public override double NextDouble()
        {
            Draws++;

            return sample;
        }
    }
}
