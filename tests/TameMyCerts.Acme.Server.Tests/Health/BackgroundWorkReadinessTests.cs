using System.Net;
using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Server.Health;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Health;

/// <summary>
/// A work unit that keeps failing is otherwise only an Error line in the Diagnostic Log: the
/// orphaned-submission sweep that never runs writes no Audit Event, and a retention sweep that
/// never runs shows first as a full database weeks later. Readiness names it once it has failed on
/// three consecutive attempts, still answering 200, and forgets it at its next success.
/// </summary>
public sealed class BackgroundWorkReadinessTests
{
    private const string Failure = "Transaction (Process ID 61) was deadlocked on lock resources with another process.";

    private const string Detail =
        "These work units have failed on 3 consecutive attempts; each is retried at its next cycle and the Diagnostic Log " +
        "has each failure with its exception. A unit clears the next time it runs and succeeds.";

    private static AcmeServerHarness Harness(IBackgroundWorkUnit workUnit)
    {
        AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer"))
            .WithSetting("Acme:Database:SizeLimitBytes", "1000")
            .WithWorkUnit(workUnit);
        harness.DatabaseSize.UsedBytes = 250;

        return harness;
    }

    [Fact]
    public async Task A_background_work_unit_failing_on_three_consecutive_attempts_degrades_readiness_until_it_next_succeeds()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        FlakyUnit unit = new("Flaky sweep") { Failure = Failure };
        using AcmeServerHarness harness = Harness(unit);

        await harness.RunAllCyclesAsync(cancellation);
        harness.Clock.Advance(TimeSpan.FromSeconds(30));
        await harness.RunBackgroundCycleAsync(cancellation);
        AcmeResponse twice = await AcmeTestClient.ReadinessAsync(harness, cancellation);

        Assert.StartsWith("""{"status":"healthy",""", twice.Body, StringComparison.Ordinal);
        Assert.EndsWith(""""backgroundWork":{"status":"healthy"}}"""", twice.Body, StringComparison.Ordinal);

        harness.Clock.Advance(TimeSpan.FromSeconds(30));
        await harness.RunBackgroundCycleAsync(cancellation);
        AcmeResponse thrice = await AcmeTestClient.ReadinessAsync(harness, cancellation);

        Assert.Equal(HttpStatusCode.OK, thrice.StatusCode);
        Assert.StartsWith("""{"status":"degraded",""", thrice.Body, StringComparison.Ordinal);
        Assert.EndsWith(
            $$$""""backgroundWork":{"status":"degraded","failing":[{"workUnit":"Flaky sweep","cycle":"background","consecutiveFailures":3,"failingSince":"2026-03-01T12:00:00Z","lastFailedAt":"2026-03-01T12:01:00Z","lastFailure":"{{{Failure}}}"}],"detail":"{{{Detail}}}"}}"""",
            thrice.Body,
            StringComparison.Ordinal);

        unit.Failure = null;
        await harness.RunBackgroundCycleAsync(cancellation);
        AcmeResponse cleared = await AcmeTestClient.ReadinessAsync(harness, cancellation);

        Assert.StartsWith("""{"status":"healthy",""", cleared.Body, StringComparison.Ordinal);
        Assert.EndsWith(""""backgroundWork":{"status":"healthy"}}"""", cleared.Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_discovery_work_unit_failing_on_three_consecutive_attempts_is_named_under_the_discovery_cycle()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        FlakyDiscoveryUnit unit = new("Flaky probe") { Failure = Failure };
        using AcmeServerHarness harness = Harness(unit);

        await harness.RunAllCyclesAsync(cancellation);
        await harness.RunDiscoveryCycleAsync(cancellation);
        await harness.RunDiscoveryCycleAsync(cancellation);
        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, cancellation);

        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
        Assert.StartsWith("""{"status":"degraded",""", ready.Body, StringComparison.Ordinal);
        Assert.EndsWith(
            $$$""""backgroundWork":{"status":"degraded","failing":[{"workUnit":"Flaky probe","cycle":"discovery","consecutiveFailures":3,"failingSince":"2026-03-01T12:00:00Z","lastFailedAt":"2026-03-01T12:00:00Z","lastFailure":"{{{Failure}}}"}],"detail":"{{{Detail}}}"}}"""",
            ready.Body,
            StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_probe_reports_a_cycle_inside_its_interval_as_not_due()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness(new FlakyUnit("unused"));
        CertificationAuthorityReachabilityWorkUnit probe =
            harness.Services.GetServices<IDiscoveryWorkUnit>().OfType<CertificationAuthorityReachabilityWorkUnit>().Single();

        Assert.Equal(BackgroundWorkUnitRun.Ran, await probe.RunAsync(cancellation));

        harness.Clock.Advance(TimeSpan.FromMinutes(1) - TimeSpan.FromSeconds(1));
        Assert.Equal(BackgroundWorkUnitRun.NotDue, await probe.RunAsync(cancellation));

        harness.Clock.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal(BackgroundWorkUnitRun.Ran, await probe.RunAsync(cancellation));
    }

    [Fact]
    public async Task A_clock_set_back_behind_the_last_probe_round_probes_at_once()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness(new FlakyUnit("unused"));
        CertificationAuthorityReachabilityWorkUnit probe =
            harness.Services.GetServices<IDiscoveryWorkUnit>().OfType<CertificationAuthorityReachabilityWorkUnit>().Single();
        await probe.RunAsync(cancellation);

        // The clock is set back a day, by a snapshot restore or by hand: the Certification
        // Authorities are probed at once rather than once the clock has caught up with the last round.
        harness.Clock.AdjustTime(harness.Clock.GetUtcNow().AddDays(-1));

        Assert.Equal(BackgroundWorkUnitRun.Ran, await probe.RunAsync(cancellation));
    }

    /// <summary>A unit that throws while <see cref="Failure"/> is set, and runs cleanly otherwise.</summary>
    private class FlakyUnit(string name) : IBackgroundWorkUnit
    {
        public string Name => name;

        public string? Failure { get; set; }

        public Task<BackgroundWorkUnitRun> RunAsync(CancellationToken cancellationToken) =>
            Failure is string failure
                ? Task.FromException<BackgroundWorkUnitRun>(new InvalidOperationException(failure))
                : Task.FromResult(BackgroundWorkUnitRun.Ran);
    }

    private sealed class FlakyDiscoveryUnit(string name) : FlakyUnit(name), IDiscoveryWorkUnit;
}
