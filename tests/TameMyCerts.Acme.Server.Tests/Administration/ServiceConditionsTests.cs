using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Administration;

/// <summary>
/// The conditions of the ACME Server's own machinery are Admin Events: the audit sink, the
/// Diagnostic Log, a work unit that keeps failing and a rejected settings edit (ADR 0009). A work
/// unit failing during a database outage is the outage, and is not written on its own.
/// </summary>
public sealed class ServiceConditionsTests
{
    private const string OfferSetting = "Acme:Validation:OfferedChallengeTypes";

    private static AcmeServerHarness Harness(IBackgroundWorkUnit? workUnit = null)
    {
        AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer"))
            .WithSetting("Acme:Database:SizeLimitBytes", "1000");
        harness.DatabaseSize.UsedBytes = 250;

        return workUnit is null ? harness : harness.WithWorkUnit(workUnit);
    }

    private static LoggingHealth Logging(AcmeServerHarness harness) => harness.Services.GetRequiredService<LoggingHealth>();

    private static async Task<BackgroundCycleReport> CycleAsync(AcmeServerHarness harness)
    {
        harness.Clock.Advance(TimeSpan.FromSeconds(30));

        return await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task Audit_Events_that_cannot_be_written_are_written_once_and_cleared_with_the_count_of_failed_writes()
    {
        using AcmeServerHarness harness = Harness();
        await CycleAsync(harness);
        Logging(harness).AuditSink.RecordFailure("Audit Event 1000 AccountCreated: The handle is invalid.");
        Logging(harness).AuditSink.RecordFailure("Audit Event 1000 AccountCreated: The handle is invalid.");

        await CycleAsync(harness);
        Logging(harness).AuditSink.RecordFailure("Audit Event 2000 CertificateIssued: The handle is invalid.");
        await CycleAsync(harness);

        AdminEvent notWritten = Assert.Single(harness.AdminEventSink.Of(AdminEvents.AuditEventsNotWritten));
        Assert.Equal("Audit Event 1000 AccountCreated: The handle is invalid.", notWritten.Field(AdminFieldNames.Reason));

        Logging(harness).AuditSink.RecordSuccess();
        await CycleAsync(harness);

        AdminEvent written = Assert.Single(harness.AdminEventSink.Of(AdminEvents.AuditEventsWrittenAgain));
        Assert.Equal(notWritten.Condition, written.Condition);
        Assert.Equal("3", written.Field(AdminFieldNames.FailedWrites));

        Logging(harness).AuditSink.RecordFailure("Audit Event 1000 AccountCreated: The handle is invalid.");
        await CycleAsync(harness);
        Logging(harness).AuditSink.RecordSuccess();
        await CycleAsync(harness);

        Assert.Equal("1", harness.AdminEventSink.Of(AdminEvents.AuditEventsWrittenAgain)[^1].Field(AdminFieldNames.FailedWrites));
    }

    [Fact]
    public async Task A_disabled_audit_channel_is_written_in_the_words_of_its_registration()
    {
        using AcmeServerHarness harness = Harness();
        harness.AuditChannelRegistration.Status = new AuditChannelRegistrationStatus(ProviderRegistered: true, ChannelExists: true, ChannelEnabled: false);

        await CycleAsync(harness);

        AdminEvent notWritten = Assert.Single(harness.AdminEventSink.Of(AdminEvents.AuditEventsNotWritten));
        Assert.Equal($"the channel {AuditChannel.ChannelName} is disabled", notWritten.Field(AdminFieldNames.Reason));
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public async Task An_unregistered_manifest_is_left_to_the_Readiness_Report_since_it_silences_the_Admin_channel_too(bool providerRegistered, bool channelExists)
    {
        using AcmeServerHarness harness = Harness();
        harness.AuditChannelRegistration.Status = new AuditChannelRegistrationStatus(providerRegistered, channelExists, ChannelEnabled: false);
        Logging(harness).AuditSink.RecordFailure("Nothing is listening to the provider TameMyCerts-ACME.");

        (await CycleAsync(harness)).AssertSucceeded();

        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.AuditEventsNotWritten));
    }

    [Fact]
    public async Task A_registration_that_cannot_be_read_leaves_the_audit_sink_s_condition_as_it_was()
    {
        using AcmeServerHarness harness = Harness();
        Logging(harness).AuditSink.RecordFailure("Audit Event 1000 AccountCreated: The handle is invalid.");
        await CycleAsync(harness);
        harness.AuditChannelRegistration.Failure = new InvalidOperationException("The RPC server is unavailable.");
        Logging(harness).AuditSink.RecordSuccess();

        await CycleAsync(harness);

        Assert.Single(harness.AdminEventSink.Of(AdminEvents.AuditEventsNotWritten));
        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.AuditEventsWrittenAgain));
    }

    [Fact]
    public async Task A_Diagnostic_Log_that_cannot_be_written_is_written_and_cleared_by_the_next_write()
    {
        using AcmeServerHarness harness = Harness();
        Logging(harness).DiagnosticLog.RecordFailure("The process cannot access the file because it is being used by another process.");

        await CycleAsync(harness);
        await CycleAsync(harness);

        AdminEvent notWritten = Assert.Single(harness.AdminEventSink.Of(AdminEvents.DiagnosticLogNotWritten));
        Assert.Equal("The process cannot access the file because it is being used by another process.", notWritten.Field(AdminFieldNames.Reason));

        Logging(harness).DiagnosticLog.RecordSuccess();
        await CycleAsync(harness);

        Assert.Equal(notWritten.Condition, Assert.Single(harness.AdminEventSink.Of(AdminEvents.DiagnosticLogWrittenAgain)).Condition);
    }

    [Fact]
    public async Task A_Diagnostic_Log_directory_found_unusable_at_the_start_is_written_with_what_the_check_found()
    {
        using AcmeServerHarness harness = Harness();
        Logging(harness).RecordDirectoryProblem("The Diagnostic Log's directory 'D:\\Logs' cannot be written to.");

        await CycleAsync(harness);

        Assert.Equal(
            "The Diagnostic Log's directory 'D:\\Logs' cannot be written to.",
            Assert.Single(harness.AdminEventSink.Of(AdminEvents.DiagnosticLogNotWritten)).Field(AdminFieldNames.Reason));
    }

    [Fact]
    public async Task A_Diagnostic_Log_directory_found_unusable_is_the_reason_written_though_writes_fail_as_well()
    {
        // The directory is the cause, a failed write only its consequence.
        using AcmeServerHarness harness = Harness();
        Logging(harness).RecordDirectoryProblem("The Diagnostic Log's directory 'D:\\Logs' cannot be written to.");
        Logging(harness).DiagnosticLog.RecordFailure("Access to the path 'D:\\Logs\\acme-server.log' is denied.");

        await CycleAsync(harness);

        Assert.Equal(
            "The Diagnostic Log's directory 'D:\\Logs' cannot be written to.",
            Assert.Single(harness.AdminEventSink.Of(AdminEvents.DiagnosticLogNotWritten)).Field(AdminFieldNames.Reason));
    }

    [Fact]
    public async Task A_work_unit_failing_three_times_in_a_row_is_written_once_and_cleared_when_it_succeeds()
    {
        FlakyUnit unit = new() { Failure = "Transaction (Process ID 61) was deadlocked." };
        using AcmeServerHarness harness = Harness(unit);

        await CycleAsync(harness);
        await CycleAsync(harness);
        await CycleAsync(harness);

        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.WorkUnitFailing));

        await CycleAsync(harness);
        await CycleAsync(harness);

        AdminEvent failing = Assert.Single(harness.AdminEventSink.Of(AdminEvents.WorkUnitFailing));
        Assert.Equal("Flaky sweep", failing.Field(AdminFieldNames.WorkUnit));
        Assert.Equal("background", failing.Field(AdminFieldNames.Cycle));
        Assert.Equal("3", failing.Field(AdminFieldNames.ConsecutiveFailures));
        Assert.Equal("Transaction (Process ID 61) was deadlocked.", failing.Field(AdminFieldNames.Reason));
        Assert.Equal("2026-03-01T12:00:30Z", failing.Field(AdminFieldNames.Since));

        unit.Failure = null;
        await CycleAsync(harness);
        await CycleAsync(harness);

        Assert.Equal(failing.Condition, Assert.Single(harness.AdminEventSink.Of(AdminEvents.WorkUnitRecovered)).Condition);
    }

    [Fact]
    public async Task Work_units_failing_while_the_database_cannot_be_reached_are_the_outage_and_not_written_until_it_ends()
    {
        FlakyUnit unit = new() { Failure = "A network-related or instance-specific error occurred." };
        using AcmeServerHarness harness = Harness(unit);
        using HttpClient client = harness.CreateClient();
        harness.DatabaseSize.Failure = new InvalidOperationException("A network-related or instance-specific error occurred.");

        for (int cycle = 0; cycle < 5; cycle++)
        {
            await CycleAsync(harness);
        }

        Assert.Single(harness.AdminEventSink.Of(AdminEvents.DatabaseCannotBeReached));
        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.WorkUnitFailing));

        harness.DatabaseSize.Failure = null;
        await CycleAsync(harness);

        Assert.Single(harness.AdminEventSink.Of(AdminEvents.DatabaseCanBeReached));
        Assert.Equal("Flaky sweep", Assert.Single(harness.AdminEventSink.Of(AdminEvents.WorkUnitFailing)).Field(AdminFieldNames.WorkUnit));
    }

    [Fact]
    public async Task A_work_unit_written_before_the_database_went_away_stays_written_and_clears_as_usual()
    {
        FlakyUnit unit = new() { Failure = "Transaction (Process ID 61) was deadlocked." };
        using AcmeServerHarness harness = Harness(unit);

        for (int cycle = 0; cycle < 4; cycle++)
        {
            await CycleAsync(harness);
        }

        harness.DatabaseSize.Failure = new InvalidOperationException("A network-related or instance-specific error occurred.");
        await CycleAsync(harness);
        unit.Failure = null;
        await CycleAsync(harness);
        await CycleAsync(harness);

        Assert.Single(harness.AdminEventSink.Of(AdminEvents.WorkUnitFailing));
        Assert.Single(harness.AdminEventSink.Of(AdminEvents.WorkUnitRecovered));
    }

    [Fact]
    public async Task A_rejected_settings_edit_is_written_once_per_distinct_failure_and_cleared_when_the_section_is_accepted()
    {
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();

        harness.ReloadList(OfferSetting, "dns-01", "htp-01");
        await CycleAsync(harness);
        await CycleAsync(harness);

        AdminEvent first = Assert.Single(harness.AdminEventSink.Of(AdminEvents.SettingsReloadRejected));
        Assert.Equal("Acme:Validation", first.Field(AdminFieldNames.Section));
        Assert.Contains("'htp-01'", first.Field(AdminFieldNames.Failures), StringComparison.Ordinal);

        harness.ReloadList(OfferSetting, "dns-01", "htpp-01");
        await CycleAsync(harness);

        Assert.Equal(2, harness.AdminEventSink.Of(AdminEvents.SettingsReloadRejected).Count);
        Assert.Equal(first.Condition, Assert.Single(harness.AdminEventSink.Of(AdminEvents.SettingsReloadRejectionEnded)).Condition);

        harness.ReloadList(OfferSetting, "dns-01", "http-01");
        await CycleAsync(harness);

        Assert.Equal(2, harness.AdminEventSink.Of(AdminEvents.SettingsReloadRejectionEnded).Count);
    }

    /// <summary>A background unit that throws while <see cref="Failure"/> is set, and runs cleanly otherwise.</summary>
    private sealed class FlakyUnit : IBackgroundWorkUnit
    {
        public string Name => "Flaky sweep";

        public string? Failure { get; set; }

        public Task<BackgroundWorkUnitRun> RunAsync(CancellationToken cancellationToken) =>
            Failure is string failure
                ? Task.FromException<BackgroundWorkUnitRun>(new InvalidOperationException(failure))
                : Task.FromResult(BackgroundWorkUnitRun.Ran);
    }
}
