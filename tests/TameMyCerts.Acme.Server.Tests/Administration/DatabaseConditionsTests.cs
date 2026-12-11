using System.Data.Common;
using System.Net;
using Microsoft.EntityFrameworkCore.Diagnostics;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Validation.Tests;

namespace TameMyCerts.Acme.Server.Tests.Administration;

/// <summary>
/// The database's conditions come from its measurement each background cycle, never from a request
/// that failed on it: one outage is one Audit Event pair, 5011 and 5012, and one Admin Event pair,
/// 6201 and 6202; its level is 6203, 6204 and 6205 beside 5002, 5003 and 5010 (ADR 0009).
/// </summary>
public sealed class DatabaseConditionsTests
{
    private const string Unreachable = "A network-related or instance-specific error occurred while establishing a connection to SQL Server.";

    private static AcmeServerHarness Harness()
    {
        AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer"))
            .WithSetting("Acme:Database:SizeLimitBytes", "1000");
        harness.DatabaseSize.UsedBytes = 250;

        return harness;
    }

    private static async Task CycleAsync(AcmeServerHarness harness)
    {
        harness.Clock.Advance(TimeSpan.FromSeconds(30));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task An_outage_is_one_Audit_Event_and_one_Admin_Event_when_it_begins_and_one_of_each_when_it_ends()
    {
        using AcmeServerHarness harness = Harness();
        await CycleAsync(harness);
        harness.DatabaseSize.Failure = new InvalidOperationException(Unreachable);

        await CycleAsync(harness);
        await CycleAsync(harness);
        await CycleAsync(harness);

        AuditEvent unreachable = harness.AuditSink.One(AuditEvents.DatabaseUnreachable);
        Assert.Equal(Unreachable, unreachable.Field(AuditFieldNames.Reason));
        AdminEvent cannot = Assert.Single(harness.AdminEventSink.Of(AdminEvents.DatabaseCannotBeReached));
        Assert.Equal(Unreachable, cannot.Field(AdminFieldNames.Reason));
        Assert.Equal("2026-03-01T12:01:00Z", cannot.Field(AdminFieldNames.Since));
        Assert.Equal(AdminEventLevel.Error, cannot.Level);

        harness.DatabaseSize.Failure = null;
        await CycleAsync(harness);
        await CycleAsync(harness);

        Assert.Equal("2026-03-01T12:01:00Z", harness.AuditSink.One(AuditEvents.DatabaseReachable).Field(AuditFieldNames.UnreachableSince));
        AdminEvent can = Assert.Single(harness.AdminEventSink.Of(AdminEvents.DatabaseCanBeReached));
        Assert.Equal(cannot.Condition, can.Condition);
        Assert.Equal("2026-03-01T12:01:00Z", can.Field(AdminFieldNames.Since));
    }

    [Fact]
    public async Task The_level_is_written_past_the_threshold_escalated_at_the_limit_and_cleared_below_the_threshold()
    {
        using AcmeServerHarness harness = Harness();
        harness.DatabaseSize.UsedBytes = 850;

        await CycleAsync(harness);
        await CycleAsync(harness);

        AdminEvent near = Assert.Single(harness.AdminEventSink.Of(AdminEvents.DatabaseNearSizeLimit));
        Assert.Equal("850", near.Field(AdminFieldNames.UsedBytes));
        Assert.Equal("1000", near.Field(AdminFieldNames.LimitBytes));
        Assert.Equal("85.0", near.Field(AdminFieldNames.Percentage));

        harness.DatabaseSize.UsedBytes = 1000;
        await CycleAsync(harness);

        AdminEvent full = Assert.Single(harness.AdminEventSink.Of(AdminEvents.DatabaseAtSizeLimit));
        Assert.Equal(near.Condition, full.Condition);
        Assert.Equal(near.Field(AdminFieldNames.Since), full.Field(AdminFieldNames.Since));

        harness.DatabaseSize.UsedBytes = 850;
        await CycleAsync(harness);

        Assert.Equal(2, harness.AdminEventSink.Of(AdminEvents.DatabaseNearSizeLimit).Count);

        harness.DatabaseSize.UsedBytes = 250;
        await CycleAsync(harness);
        await CycleAsync(harness);

        AdminEvent normal = Assert.Single(harness.AdminEventSink.Of(AdminEvents.DatabaseBelowSizeThreshold));
        Assert.Equal(near.Condition, normal.Condition);
        Assert.Equal("250", normal.Field(AdminFieldNames.UsedBytes));
    }

    [Fact]
    public async Task Requests_failing_on_a_busy_database_for_minutes_are_6206_and_a_quiet_minute_clears_it_with_6207()
    {
        BusyDatabase busy = new();
        using AcmeServerHarness harness = Harness().WithDatabaseInterceptor(busy);
        using HttpClient client = harness.CreateClient();
        await CycleAsync(harness);
        busy.Failing = true;

        for (int minute = 0; minute <= 2; minute++)
        {
            using HttpResponseMessage response = await client.GetAsync(AcmeTestClient.NewNonceUrl, TestContext.Current.CancellationToken);

            Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
            Assert.Equal("60", Assert.Single(response.Headers.GetValues("Retry-After")));
            harness.Clock.Advance(TimeSpan.FromMinutes(1));
        }

        AdminEvent raised = Assert.Single(harness.AdminEventSink.Of(AdminEvents.DatabaseBusy));
        Assert.Equal("a lock request timed out (SQL Server error 1222)", raised.Field(AdminFieldNames.Reason));
        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.UnhandledExceptionsThrown));
        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.DatabaseCannotBeReached));

        busy.Failing = false;
        await CycleAsync(harness);

        AdminEvent cleared = Assert.Single(harness.AdminEventSink.Of(AdminEvents.DatabaseNoLongerBusy));
        Assert.Equal(raised.Condition, cleared.Condition);
        Assert.Equal(raised.Field(AdminFieldNames.Since), cleared.Field(AdminFieldNames.Since));
    }

    /// <summary>Fails every statement with a lock timeout while <see cref="Failing"/> is set, the way a blocked database does.</summary>
    private sealed class BusyDatabase : DbCommandInterceptor
    {
        public bool Failing { get; set; }

        public override ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default) =>
            Failing ? throw SqlFailures.WithNumber(1222) : ValueTask.FromResult(result);

        public override ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default) =>
            Failing ? throw SqlFailures.WithNumber(1222) : ValueTask.FromResult(result);
    }
}
