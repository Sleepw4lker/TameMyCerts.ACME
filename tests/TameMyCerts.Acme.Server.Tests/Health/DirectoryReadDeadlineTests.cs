using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.DirectoryServices.Discovery;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Health;

/// <summary>
/// A domain controller that accepts the LDAP connection and never answers the bind, seen from
/// outside: the discovery cycle still completes and the probe rounds go on, the Readiness Report
/// calls discovery stale in its usual words once the view is old enough, and a first read that
/// hangs at startup starts the ACME Server empty rather than holding its start (ADR 0055).
/// </summary>
public sealed class DirectoryReadDeadlineTests
{
    private const string Contoso = "CONTOSO-ISSUING-CA";
    private const string DirectoryPath = "/acme/directory";

    private static readonly TimeSpan s_patience = TimeSpan.FromSeconds(30);

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness()
            .WithCertificationAuthority(Contoso, new CertificateTemplateSpec("AcmeWebServer"))
            .WithSetting("Logging:LogLevel:Default", "Information");

    /// <summary>Makes every read of Active Directory hang until <paramref name="release"/> completes, and signals when one has started.</summary>
    private static TaskCompletionSource Hang(AcmeServerHarness harness, Task release)
    {
        TaskCompletionSource started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        harness.ActiveDirectory.WhileReading = () =>
        {
            started.TrySetResult();

            return release;
        };

        return started;
    }

    /// <summary>
    /// Moves the clock past the read's deadline until <paramref name="task"/> ends. More than once
    /// only when the clock moved before the deadline was set, which a test cannot see from outside.
    /// </summary>
    private static async Task<T> PastTheDeadlineAsync<T>(AcmeServerHarness harness, Task<T> task)
    {
        while (!task.IsCompleted)
        {
            harness.Clock.Advance(DiscoveredCertificationAuthorityCatalog.ReadDeadline);
            await Task.WhenAny(task, Task.Delay(100, TestContext.Current.CancellationToken));
        }

        return await task;
    }

    private static async Task WaitForAsync(Func<bool> condition)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeout.CancelAfter(s_patience);

        while (!condition())
        {
            await Task.Delay(10, timeout.Token);
        }
    }

    private static string Entry(string body, string name)
    {
        int start = body.IndexOf($$"""{"name":"{{name}}",""", StringComparison.Ordinal);

        return body[start..(body.IndexOf('}', start) + 1)];
    }

    private static string Discovery(string body)
    {
        int start = body.IndexOf("\"discovery\":{", StringComparison.Ordinal);

        return body[start..body.IndexOf(",\"certificateTemplates\":", start, StringComparison.Ordinal)];
    }

    private static CertificationAuthorityReachabilityMonitor Monitor(AcmeServerHarness harness) =>
        harness.Services.GetRequiredService<CertificationAuthorityReachabilityMonitor>();

    private static bool ReturnedLate(AcmeServerHarness harness) =>
        harness.Log.Entries.Any(entry => entry.Message.StartsWith("The read of Active Directory returned after", StringComparison.Ordinal));

    [Fact]
    public async Task A_hung_read_in_the_discovery_cycle_ends_at_its_deadline_the_probe_rounds_go_on_and_discovery_turns_stale_in_its_usual_words()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        _ = harness.CreateClient();
        await harness.RunDiscoveryCycleAsync(cancellation);
        DateTimeOffset readAt = harness.Clock.GetUtcNow();
        TaskCompletionSource never = new();
        TaskCompletionSource started = Hang(harness, never.Task);

        // The refresh falls due and its read hangs: the cycle, and the probe round in it, end
        // once the deadline has passed. The probe round runs beside the read and takes the clock
        // on a thread of its own, so the clock moves on only once that round has recorded.
        harness.Clock.Advance(TimeSpan.FromMinutes(5));
        DateTimeOffset hungAt = harness.Clock.GetUtcNow();
        Task<BackgroundCycleReport> held = harness.RunDiscoveryCycleAsync(cancellation);
        await started.Task.WaitAsync(s_patience, cancellation);
        await WaitForAsync(() => Monitor(harness).LastProbedAt == hungAt);
        BackgroundCycleReport report = await PastTheDeadlineAsync(harness, held);
        DateTimeOffset? probedInTheHeldCycle = Monitor(harness).LastProbedAt;

        // Round after round, a minute apart, until the view is older than the staleness threshold:
        // each refresh that falls due finds the read still outstanding and makes no second one.
        List<DateTimeOffset?> probedAt = [];

        while (harness.Clock.GetUtcNow() - readAt <= TimeSpan.FromMinutes(16))
        {
            harness.Clock.Advance(TimeSpan.FromMinutes(1));
            await harness.RunDiscoveryCycleAsync(cancellation).WaitAsync(s_patience, cancellation);
            probedAt.Add(Monitor(harness).LastProbedAt);
        }

        string body = (await AcmeTestClient.ReadinessAsync(harness, cancellation)).Body;

        Assert.True(report.Succeeded);
        Assert.Equal(hungAt, probedInTheHeldCycle);
        Assert.Equal(probedAt.Distinct().Count(), probedAt.Count);
        Assert.Equal(harness.Clock.GetUtcNow(), probedAt[^1]);
        Assert.Equal(2, harness.ActiveDirectory.Reads);
        Assert.StartsWith("""
            "discovery":{"status":"degraded","lastRefreshedAt":"2026-03-01T12:00:00Z","ageSeconds":1020,
            """, Discovery(body), StringComparison.Ordinal);
        Assert.EndsWith("""
            "detail":"Active Directory was last read 00:17:00 ago, longer than the configured 00:15:00. The last known good view is being served."
            """, Discovery(body), StringComparison.Ordinal);
        Assert.Contains("\"status\":\"healthy\"", Entry(body, Contoso), StringComparison.Ordinal);
        string expired = $"Active Directory did not answer within 60 seconds; the read has been waiting since {hungAt.UtcDateTime:yyyy'-'MM'-'dd HH':'mm':'ss}Z.";
        LogCaptureEntry[] outages = [.. harness.Log.Entries.Where(entry => entry.Message.StartsWith("Active Directory could not be read.", StringComparison.Ordinal))];
        Assert.NotEmpty(outages);
        Assert.All(outages, outage =>
        {
            Assert.Equal(LogLevel.Error, outage.Level);
            Assert.Contains(expired, outage.Exception, StringComparison.Ordinal);
        });
    }

    [Fact]
    public async Task A_first_read_that_hangs_at_startup_starts_the_ACME_Server_empty_and_the_next_refresh_heals_it()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        TaskCompletionSource release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource started = Hang(harness, release.Task);

        Task<HttpClient> starting = Task.Run(() => harness.CreateClient(), cancellation);
        await started.Task.WaitAsync(s_patience, cancellation);
        using HttpClient client = await PastTheDeadlineAsync(harness, starting);

        string body = (await AcmeTestClient.ReadinessAsync(harness, cancellation)).Body;
        using HttpResponseMessage refused = await client.GetAsync(DirectoryPath, cancellation);
        string refusal = await refused.Content.ReadAsStringAsync(cancellation);

        // The domain controller answers again: the abandoned read returns, and the next refresh
        // reads afresh.
        release.SetResult();
        await WaitForAsync(() => ReturnedLate(harness));
        harness.Clock.Advance(TimeSpan.FromMinutes(5));
        await harness.RunAllCyclesAsync(cancellation);
        using HttpResponseMessage healed = await client.GetAsync(DirectoryPath, cancellation);

        Assert.Equal(
            """
            "discovery":{"status":"unhealthy","certificationAuthorities":0,"publishedTemplates":0,"detail":"Active Directory has never been read successfully, so no Certificate Template can be served."
            """,
            Discovery(body));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, refused.StatusCode);
        Assert.Contains("\"type\":\"https://docs.tamemycerts.com/acme-server/problems/noProfileOffered\"", refusal, StringComparison.Ordinal);
        LogCaptureEntry outage = Assert.Single(harness.Log.Entries, entry => entry.Message.StartsWith("Active Directory could not be read", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Error, outage.Level);
        Assert.Equal("Active Directory could not be read and no view has been read yet. No Certificate Template can be served until it is.", outage.Message);
        Assert.Contains("Active Directory did not answer within 60 seconds; the read has been waiting since 2026-03-01 12:00:00Z.", outage.Exception, StringComparison.Ordinal);
        Assert.Equal(LogLevel.Information, Assert.Single(harness.Log.Entries, entry => entry.Message.StartsWith("The read of Active Directory returned after", StringComparison.Ordinal)).Level);
        Assert.Equal(HttpStatusCode.OK, healed.StatusCode);
        Assert.Equal(2, harness.ActiveDirectory.Reads);
    }
}
