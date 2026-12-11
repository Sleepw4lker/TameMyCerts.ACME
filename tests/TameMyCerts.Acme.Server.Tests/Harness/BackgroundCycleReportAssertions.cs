using TameMyCerts.Acme.Domain.BackgroundWork;

namespace TameMyCerts.Acme.Server.Tests.Harness;

/// <summary>
/// A cycle records what a work unit throws in its report instead of letting it escape, so a test
/// that asserts nothing was written proves nothing until it has asserted that every unit ran.
/// </summary>
internal static class BackgroundCycleReportAssertions
{
    /// <summary>Asserts that every unit of the cycle ran without throwing, naming each one that threw and what it threw.</summary>
    public static void AssertSucceeded(this BackgroundCycleReport report) =>
        Assert.True(
            report.Succeeded,
            string.Join("; ", report.Outcomes.Where(outcome => !outcome.Succeeded).Select(outcome => outcome.Name + ": " + outcome.Failure)));
}
