using TameMyCerts.Acme.Server.Logging;

namespace TameMyCerts.Acme.Server.Tests.Logging;

/// <summary>What earlier processes left behind is bounded at every start, so the footprint is known.</summary>
public sealed class DiagnosticLogDirectorySweepTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "tamemycerts-acme-tests", "sweep-" + Guid.NewGuid().ToString("N"));

    public DiagnosticLogDirectorySweepTests() => Directory.CreateDirectory(_directory);

    public void Dispose()
    {
        if (Directory.Exists(_directory))
        {
            Directory.Delete(_directory, recursive: true);
        }
    }

    private string Touch(string name, int ageMinutes)
    {
        string path = Path.Combine(_directory, name);
        File.WriteAllText(path, name);
        File.SetLastWriteTimeUtc(path, DateTime.UtcNow.AddMinutes(-ageMinutes));

        return path;
    }

    private int Sweep(int retainedFileCountLimit, int retainedDays = 14, int currentProcessId = 1) =>
        DiagnosticLogDirectorySweep.Run(_directory, retainedFileCountLimit, retainedDays, DateTimeOffset.UtcNow, currentProcessId);

    [Fact]
    public void Keeps_the_newest_files_up_to_the_retained_count_and_deletes_the_rest()
    {
        Touch("acme-100.log", ageMinutes: 30);
        Touch("acme-100_001.log", ageMinutes: 20);
        Touch("acme-200.log", ageMinutes: 10);
        Touch("acme-300.log", ageMinutes: 1);
        Touch("unrelated.txt", ageMinutes: 60);

        int deleted = Sweep(retainedFileCountLimit: 2);

        Assert.Equal(2, deleted);
        Assert.Equal(
            ["acme-200.log", "acme-300.log", "unrelated.txt"],
            Directory.GetFiles(_directory).Select(Path.GetFileName).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Leaves_a_file_another_worker_still_holds_open()
    {
        Touch("acme-100.log", ageMinutes: 30);
        string held = Touch("acme-200.log", ageMinutes: 20);
        Touch("acme-300.log", ageMinutes: 1);
        using FileStream open = new(held, FileMode.Open, FileAccess.Write, FileShare.Read);

        int deleted = Sweep(retainedFileCountLimit: 1);

        Assert.Equal(1, deleted);
        Assert.True(File.Exists(held));
    }

    [Fact]
    public void Deletes_files_last_written_more_than_the_retained_days_ago_and_keeps_newer_ones()
    {
        Touch("acme-100-20260101.log", ageMinutes: 15 * 24 * 60);
        Touch("acme-100-20260110.log", ageMinutes: 14 * 24 * 60 + 1);
        Touch("acme-200-20260120.log", ageMinutes: 13 * 24 * 60);
        Touch("acme-200-20260121.log", ageMinutes: 5);

        int deleted = Sweep(retainedFileCountLimit: 10);

        Assert.Equal(2, deleted);
        Assert.Equal(
            ["acme-200-20260120.log", "acme-200-20260121.log"],
            Directory.GetFiles(_directory).Select(Path.GetFileName).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void A_file_last_written_exactly_the_retained_days_ago_is_kept()
    {
        // "More than" the retained days: a file at the cutoff itself has not outlived them yet.
        DateTimeOffset now = new(2026, 3, 15, 12, 0, 0, TimeSpan.Zero);
        string atCutoff = Path.Combine(_directory, "acme-100-20260301.log");
        string pastCutoff = Path.Combine(_directory, "acme-100-20260228.log");
        File.WriteAllText(atCutoff, "at");
        File.WriteAllText(pastCutoff, "past");
        File.SetLastWriteTimeUtc(atCutoff, now.UtcDateTime.AddDays(-14));
        File.SetLastWriteTimeUtc(pastCutoff, now.UtcDateTime.AddDays(-14).AddTicks(-1));

        int deleted = DiagnosticLogDirectorySweep.Run(_directory, retainedFileCountLimit: 10, retainedDays: 14, now, currentProcessId: 1);

        Assert.Equal(1, deleted);
        Assert.True(File.Exists(atCutoff));
        Assert.False(File.Exists(pastCutoff));
    }

    [Fact]
    public void The_count_limit_still_applies_to_files_inside_the_retained_days()
    {
        Touch("acme-100-20260101.log", ageMinutes: 3 * 24 * 60);
        Touch("acme-100-20260102.log", ageMinutes: 2 * 24 * 60);
        Touch("acme-100-20260103.log", ageMinutes: 24 * 60);

        Assert.Equal(2, Sweep(retainedFileCountLimit: 1));
        Assert.Equal(["acme-100-20260103.log"], Directory.GetFiles(_directory).Select(Path.GetFileName));
    }

    [Fact]
    public void Never_deletes_the_newest_file_of_the_current_process_however_old_it_is()
    {
        Touch("acme-7-20260101.log", ageMinutes: 30 * 24 * 60);
        Touch("acme-7-20260102.log", ageMinutes: 29 * 24 * 60);
        Touch("acme-8-20260103.log", ageMinutes: 60);

        int deleted = Sweep(retainedFileCountLimit: 1, currentProcessId: 7);

        Assert.Equal(1, deleted);
        Assert.Equal(
            ["acme-7-20260102.log", "acme-8-20260103.log"],
            Directory.GetFiles(_directory).Select(Path.GetFileName).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void A_file_held_open_past_its_age_is_skipped_and_the_rest_are_still_swept()
    {
        string held = Touch("acme-100-20260101.log", ageMinutes: 20 * 24 * 60);
        Touch("acme-100-20260102.log", ageMinutes: 19 * 24 * 60);
        using FileStream open = new(held, FileMode.Open, FileAccess.Write, FileShare.Read);

        Assert.Equal(1, Sweep(retainedFileCountLimit: 10));
        Assert.True(File.Exists(held));
    }

    [Fact]
    public void A_directory_that_does_not_exist_yet_is_nothing_to_sweep()
    {
        Assert.Equal(0, DiagnosticLogDirectorySweep.Run(Path.Combine(_directory, "missing"), 1, 14, DateTimeOffset.UtcNow, 1));
    }

    [Fact]
    public void A_directory_that_may_be_written_but_not_listed_sweeps_nothing_and_throws_nothing()
    {
        // The startup sweep runs before the Diagnostic Log exists; a throw here stopped the start,
        // which a bad log directory must never do (ADR 0028). The startup check reports it instead.
        string expired = Touch("acme-100.log", ageMinutes: 30 * 24 * 60);

        using (ListingDenied.On(_directory))
        {
            Assert.Equal(0, Sweep(retainedFileCountLimit: 1));
        }

        Assert.True(File.Exists(expired));
    }

    [Fact]
    public void A_file_that_may_not_be_deleted_is_left_to_its_owner()
    {
        Touch("acme-100.log", ageMinutes: 30);
        string readOnly = Touch("acme-200.log", ageMinutes: 20);
        Touch("acme-300.log", ageMinutes: 1);
        File.SetAttributes(readOnly, FileAttributes.ReadOnly);

        try
        {
            int deleted = Sweep(retainedFileCountLimit: 1);

            Assert.Equal(1, deleted);
            Assert.True(File.Exists(readOnly));
        }
        finally
        {
            File.SetAttributes(readOnly, FileAttributes.Normal);
        }
    }
}
