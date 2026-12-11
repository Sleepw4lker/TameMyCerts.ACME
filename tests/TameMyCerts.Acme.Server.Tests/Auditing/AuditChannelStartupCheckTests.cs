using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Auditing;

/// <summary>
/// A missing installer step is a loud deployment error at startup and degraded health, never a
/// per-request surprise — and never a reason not to start (ADR 0028).
/// </summary>
public sealed class AuditChannelStartupCheckTests
{
    private static LoggingHealth HealthOf(AcmeServerHarness harness) => harness.Services.GetRequiredService<LoggingHealth>();

    [Fact]
    public void A_registered_and_enabled_channel_is_checked_once_and_reported_healthy()
    {
        using AcmeServerHarness harness = new();
        using HttpClient client = harness.CreateClient();

        Assert.Equal(1, harness.AuditChannelRegistration.Inspections);
        Assert.False(HealthOf(harness).AuditSink.IsDegraded);
    }

    [Fact]
    public void A_usable_channel_is_named_in_the_Diagnostic_Log_at_Information()
    {
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithSetting("Logging:LogLevel:" + typeof(AuditChannelStartupCheck).FullName, "Information");

        using HttpClient client = harness.CreateClient();

        LogCaptureEntry line = Assert.Single(harness.Log.Entries, entry => entry.Category == typeof(AuditChannelStartupCheck).FullName);
        Assert.Equal(LogLevel.Information, line.Level);
        Assert.Equal("The audit channel TameMyCerts-ACME/Operational is registered and enabled.", line.Message);
    }

    [Theory]
    [InlineData(false, true, true, "the provider TameMyCerts-ACME is not registered")]
    [InlineData(true, false, false, "the channel TameMyCerts-ACME/Operational does not exist")]
    [InlineData(true, true, false, "the channel TameMyCerts-ACME/Operational is disabled")]
    [InlineData(false, false, false, "the provider TameMyCerts-ACME is not registered; the channel TameMyCerts-ACME/Operational does not exist")]
    public void A_missing_registration_degrades_the_audit_sink_and_says_what_is_missing_but_the_ACME_Server_starts(
        bool providerRegistered,
        bool channelExists,
        bool channelEnabled,
        string problem)
    {
        using AcmeServerHarness harness = new();
        harness.AuditChannelRegistration.Status = new AuditChannelRegistrationStatus(providerRegistered, channelExists, channelEnabled);

        using HttpClient client = harness.CreateClient();

        Assert.True(HealthOf(harness).AuditSink.IsDegraded);
        Assert.Equal($"The audit channel is not usable: {problem}.", HealthOf(harness).AuditSink.LastFailure);
        Assert.Equal(problem, harness.AuditChannelRegistration.Status.Describe());
    }

    [Fact]
    public void An_Event_Log_service_that_cannot_be_asked_degrades_the_sink_too()
    {
        using AcmeServerHarness harness = new();
        harness.AuditChannelRegistration.Failure = new InvalidOperationException("The RPC server is unavailable.");

        using HttpClient client = harness.CreateClient();

        Assert.True(HealthOf(harness).AuditSink.IsDegraded);
        Assert.Contains("the Event Log service could not be asked: The RPC server is unavailable.", HealthOf(harness).AuditSink.LastFailure);
    }

    [Fact]
    public void A_channel_that_is_not_usable_is_an_Error_in_the_Diagnostic_Log_with_the_remedy()
    {
        // A degraded audit channel is one of the conditions the Diagnostic Log's default level
        // exists for (docs/operations/diagnostic-log.md): Audit Events are being lost.
        using AcmeServerHarness harness = new();
        harness.AuditChannelRegistration.Status = new AuditChannelRegistrationStatus(true, true, false);

        using HttpClient client = harness.CreateClient();

        LogCaptureEntry line = Assert.Single(harness.Log.Entries, entry => entry.Message.StartsWith("The audit channel is not usable", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Error, line.Level);
        Assert.Equal(
            "The audit channel is not usable: the channel TameMyCerts-ACME/Operational is disabled. Audit Events are being lost. "
                + "Register the manifest with the wevtutil commands in the User Guide chapter \"The audit channel\", or repair the installation.",
            line.Message);
    }

    [Fact]
    public void An_Event_Log_service_that_cannot_be_asked_is_an_Error_with_the_exception_as_well()
    {
        using AcmeServerHarness harness = new();
        harness.AuditChannelRegistration.Failure = new InvalidOperationException("The RPC server is unavailable.");

        using HttpClient client = harness.CreateClient();

        LogCaptureEntry inspection = Assert.Single(harness.Log.Entries, entry => entry.Message == "The audit channel's registration could not be inspected.");
        Assert.Equal(LogLevel.Error, inspection.Level);
        Assert.Contains("The RPC server is unavailable.", inspection.Exception, StringComparison.Ordinal);
        LogCaptureEntry unusable = Assert.Single(harness.Log.Entries, entry => entry.Message.StartsWith("The audit channel is not usable", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Error, unusable.Level);
    }

    [Fact]
    public void A_successful_write_afterwards_clears_the_degradation_since_the_sink_is_evidently_writing()
    {
        using AcmeServerHarness harness = new();
        harness.AuditChannelRegistration.Status = new AuditChannelRegistrationStatus(false, false, false);
        using HttpClient client = harness.CreateClient();
        Assert.True(HealthOf(harness).AuditSink.IsDegraded);

        harness.Clock.Advance(TimeSpan.FromSeconds(1));
        harness.Services.GetRequiredService<Domain.Ports.IAuditSink>().Write(AuditEvents.ServiceStoppedEvent(AuditEnvelope.ForService("test")));

        Assert.False(HealthOf(harness).AuditSink.IsDegraded);
    }
}
