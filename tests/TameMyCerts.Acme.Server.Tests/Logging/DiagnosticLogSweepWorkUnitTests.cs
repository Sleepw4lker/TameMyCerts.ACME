using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Server.Logging;

namespace TameMyCerts.Acme.Server.Tests.Logging;

/// <summary>A worker that runs for weeks still deletes what has aged out, once an hour at most.</summary>
public sealed class DiagnosticLogSweepWorkUnitTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "tamemycerts-acme-tests", "sweepunit-" + Guid.NewGuid().ToString("N"));
    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(2026, 10, 24, 12, 0, 0, TimeSpan.Zero));

    public DiagnosticLogSweepWorkUnitTests() => Directory.CreateDirectory(_directory);

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private DiagnosticLogSweepWorkUnit Unit() =>
        new(Options.Create(new DiagnosticLogOptions { Directory = _directory }), _clock);

    private string Touch(string name, TimeSpan age)
    {
        string path = Path.Combine(_directory, name);
        File.WriteAllText(path, name);
        File.SetLastWriteTimeUtc(path, _clock.GetUtcNow().UtcDateTime - age);

        return path;
    }

    [Fact]
    public async Task Deletes_files_older_than_the_retained_days_and_keeps_newer_ones()
    {
        string old = Touch("acme-1-20260101.log", TimeSpan.FromDays(15));
        string recent = Touch("acme-1-20261020.log", TimeSpan.FromDays(4));

        await Unit().RunAsync(CancellationToken.None);

        Assert.False(File.Exists(old));
        Assert.True(File.Exists(recent));
    }

    [Fact]
    public async Task Sweeps_at_most_once_per_interval()
    {
        DiagnosticLogSweepWorkUnit unit = Unit();
        Assert.Equal(BackgroundWorkUnitRun.Ran, await unit.RunAsync(CancellationToken.None));

        string aged = Touch("acme-1-20260101.log", TimeSpan.FromDays(20));
        _clock.Advance(DiagnosticLogSweepWorkUnit.Interval - TimeSpan.FromSeconds(1));
        Assert.Equal(BackgroundWorkUnitRun.NotDue, await unit.RunAsync(CancellationToken.None));
        Assert.True(File.Exists(aged));

        _clock.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal(BackgroundWorkUnitRun.Ran, await unit.RunAsync(CancellationToken.None));
        Assert.False(File.Exists(aged));
    }

    [Fact]
    public async Task A_clock_set_back_behind_the_last_sweep_sweeps_at_once()
    {
        DiagnosticLogSweepWorkUnit unit = Unit();
        await unit.RunAsync(CancellationToken.None);

        // The clock is set back a day, by a snapshot restore or by hand: the sweep runs at once
        // rather than once the clock has caught up with the last one.
        _clock.AdjustTime(_clock.GetUtcNow().AddDays(-1));
        string aged = Touch("acme-1-20260101.log", TimeSpan.FromDays(20));
        Assert.Equal(BackgroundWorkUnitRun.Ran, await unit.RunAsync(CancellationToken.None));

        Assert.False(File.Exists(aged));
    }

    [Fact]
    public void Is_named_for_the_cycles_report()
    {
        Assert.Equal("Diagnostic Log retention", Unit().Name);
    }
}
