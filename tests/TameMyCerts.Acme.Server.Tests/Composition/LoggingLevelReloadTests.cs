using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Server.Logging;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Composition;

/// <summary>
/// A <c>Logging:LogLevel</c> value the logging stack refuses is judged like a rejected
/// <c>Acme</c> section (ADR 0059): the previous filters stay in force, as the logging stack
/// already keeps them, and the three signals say so instead of a 4002 claiming the change.
/// </summary>
public sealed class LoggingLevelReloadTests
{
    private const string Category = "TameMyCerts.Acme.ProtocolTrace";

    private const string DefaultLevel = "Logging:LogLevel:Default";

    private static bool DebugEnabled(AcmeServerHarness harness) =>
        harness.Services.GetRequiredService<ILoggerFactory>().CreateLogger(Category).IsEnabled(LogLevel.Debug);

    /// <summary>
    /// Reloads a level the logging stack refuses. Its own options monitor throws inside the
    /// reload, which a deployment loses on the file watcher's thread and the test's direct reload
    /// hears; every other listener has run by then.
    /// </summary>
    private static void ReloadRefused(AcmeServerHarness harness, string key, string value)
    {
        AggregateException thrown = Assert.Throws<AggregateException>(() => harness.ReloadConfiguration(key, value));
        Assert.All(thrown.InnerExceptions, exception => Assert.Contains($"'{value}' is not supported", exception.Message));
    }

    [Fact]
    public async Task A_level_that_is_not_a_log_level_is_rejected_three_ways_and_not_recorded_as_a_change()
    {
        // Before this, 4002 said 'Warning' -> 'Debgu', nothing else said anything, and the next
        // start failed on the value.
        using AcmeServerHarness harness = new();
        using HttpClient client = harness.CreateClient();

        ReloadRefused(harness, DefaultLevel, "Debgu");

        Assert.False(DebugEnabled(harness));
        Assert.Empty(harness.AuditSink.Of(AuditEvents.ConfigurationReloaded));
        AuditEvent rejected = harness.AuditSink.One(AuditEvents.ConfigurationReloadRejected);
        Assert.Equal("Logging", rejected.Field(AuditFieldNames.Section));
        Assert.Equal(
            "Logging:LogLevel:Default: 'Debgu' is not a log level; it takes Trace, Debug, Information, Warning, Error, Critical or None.",
            rejected.Field(AuditFieldNames.Failures));
        Assert.Single(
            harness.Log.Entries,
            entry => entry.Level == LogLevel.Error && entry.Message.Contains("section Logging was rejected", StringComparison.Ordinal));
        AcmeResponse degraded = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);
        Assert.Contains(""""configuration":{"status":"degraded","rejected":[{"section":"Logging","""", degraded.Body);
    }

    [Fact]
    public async Task A_corrected_level_clears_the_rejection_takes_effect_and_is_recorded_against_the_level_in_force()
    {
        using AcmeServerHarness harness = new();
        using HttpClient client = harness.CreateClient();

        ReloadRefused(harness, DefaultLevel, "Debgu");
        harness.ReloadConfiguration(DefaultLevel, "debug");

        Assert.True(DebugEnabled(harness));
        AuditEvent reloaded = harness.AuditSink.One(AuditEvents.ConfigurationReloaded);
        Assert.Equal("Logging:LogLevel:Default: 'Warning' -> 'debug'", reloaded.Field(AuditFieldNames.Changes));
        AcmeResponse healthy = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);
        Assert.Contains(""""configuration":{"status":"healthy"}"""", healthy.Body);
    }

    [Fact]
    public void A_refused_level_keeps_the_whole_Logging_section_out_of_the_change_record_and_leaves_other_sections_in_it()
    {
        // The logging stack refuses the section whole, so a valid level saved beside the bad one
        // does not take effect either; an Acme change does.
        using AcmeServerHarness harness = new();
        using HttpClient client = harness.CreateClient();

        ReloadRefused(harness, "Logging:LogLevel:System", "Loud");
        Assert.Throws<AggregateException>(() => harness.ReloadConfiguration("Logging:LogLevel:Microsoft", "Error"));
        Assert.Throws<AggregateException>(() => harness.ReloadConfiguration("Acme:Health:AuditChannelMinimumRetention", "1.00:00:00"));

        AuditEvent reloaded = harness.AuditSink.One(AuditEvents.ConfigurationReloaded);
        Assert.Equal("Acme:Health:AuditChannelMinimumRetention: '7.00:00:00' -> '1.00:00:00'", reloaded.Field(AuditFieldNames.Changes));
        Assert.Single(harness.AuditSink.Of(AuditEvents.ConfigurationReloadRejected));
    }

    [Fact]
    public void A_provider_specific_level_is_judged_too_and_an_empty_one_is_skipped_as_the_logging_stack_skips_it()
    {
        using AcmeServerHarness harness = new();
        using HttpClient client = harness.CreateClient();

        harness.ReloadConfiguration("Logging:LogLevel:Microsoft.Hosting", string.Empty);
        Assert.Empty(harness.AuditSink.Of(AuditEvents.ConfigurationReloadRejected));

        ReloadRefused(harness, "Logging:EventLog:LogLevel:Default", "Loud");

        AuditEvent rejected = harness.AuditSink.One(AuditEvents.ConfigurationReloadRejected);
        Assert.StartsWith("Logging:EventLog:LogLevel:Default: 'Loud' is not a log level", rejected.Field(AuditFieldNames.Failures));
    }

    [Fact]
    public void Judging_the_levels_needs_the_configuration_they_are_read_from()
    {
        Assert.Throws<ArgumentNullException>(() => LogLevelSettings.Refused(null!));
    }
}
