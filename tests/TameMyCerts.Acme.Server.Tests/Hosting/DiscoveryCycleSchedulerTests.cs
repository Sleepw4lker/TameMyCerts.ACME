using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Server.Hosting;

namespace TameMyCerts.Acme.Server.Tests.Hosting;

/// <summary>
/// The discovery cycle runs at once and then on its ticks, and never overlaps itself: a cycle
/// held up by a Certification Authority delays the next discovery cycle, nothing else (ADR 0005).
/// </summary>
public sealed class DiscoveryCycleSchedulerTests : IDisposable
{
    private readonly FakeTimeProvider _clock = new();
    private readonly CancellationTokenSource _stop = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
    private readonly SemaphoreSlim _started = new(0);
    private readonly SemaphoreSlim _gate = new(0);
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
        Task.Run(() => new DiscoveryCycleScheduler(_clock).RunAsync(CycleAsync, _stop.Token), TestContext.Current.CancellationToken);

    private async Task CycleAsync(CancellationToken cancellationToken)
    {
        if (Interlocked.Increment(ref _running) > 1)
        {
            Interlocked.Increment(ref _overlaps);
        }

        Interlocked.Increment(ref _cycles);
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
    public async Task The_first_cycle_runs_at_once()
    {
        Task scheduler = Start();

        await CycleStarted();
        _gate.Release();

        Assert.Equal(1, _cycles);
        await StopAsync(scheduler);
    }

    [Fact]
    public async Task Without_a_tick_no_further_cycle_starts()
    {
        Task scheduler = Start();
        await CycleStarted();
        _gate.Release();

        bool another = await _started.WaitAsync(TimeSpan.FromMilliseconds(500), TestContext.Current.CancellationToken);

        Assert.False(another);
        Assert.Equal(1, _cycles);
        await StopAsync(scheduler);
    }

    [Fact]
    public async Task A_tick_starts_a_cycle_once_the_one_before_has_finished()
    {
        Task scheduler = Start();
        await CycleStarted();
        _gate.Release();

        _clock.Advance(DiscoveryCycleScheduler.TickInterval);
        await CycleStarted();
        _gate.Release();

        Assert.Equal(2, _cycles);
        Assert.Equal(0, _overlaps);
        await StopAsync(scheduler);
    }

    [Fact]
    public async Task Ticks_during_a_running_cycle_start_no_second_cycle_and_count_once_afterwards()
    {
        Task scheduler = Start();
        await CycleStarted();

        _clock.Advance(DiscoveryCycleScheduler.TickInterval * 3);
        Assert.Equal(1, _cycles);

        _gate.Release();
        await CycleStarted();
        _gate.Release();

        bool third = await _started.WaitAsync(TimeSpan.FromMilliseconds(500), TestContext.Current.CancellationToken);

        Assert.False(third);
        Assert.Equal(2, _cycles);
        Assert.Equal(0, _overlaps);
        await StopAsync(scheduler);
    }
}
