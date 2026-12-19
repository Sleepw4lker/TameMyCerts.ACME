using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Server.Hosting;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Server.Tests.Hosting;

/// <summary>
/// A database that cannot be reached at startup does not keep the ACME Server down, and does not
/// let it skip the schema check either: the background cycle asks again until the database
/// answers, readiness says the schema is unchecked meanwhile, and a mismatch found late ends the
/// ACME Server the way one found at startup does (ADR 0029).
/// </summary>
public sealed class DatabaseSchemaCheckTests
{
    private const string FromTheFuture = "29990101000000_FromTheFuture";

    private const string SchemaUnchecked =
        "The schema could not be checked yet; it is checked every background cycle until the database answers.";

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer"))
            .WithSetting("Acme:Database:SizeLimitBytes", "1000")
            .WithSetting("Logging:LogLevel:" + typeof(DatabaseSchemaCheck).FullName, "Information");

    private static LogCaptureEntry[] Logged(AcmeServerHarness harness, LogLevel level) =>
        [.. harness.Log.Entries.Where(entry => entry.Category == typeof(DatabaseSchemaCheck).FullName && entry.Level == level)];

    [Fact]
    public async Task A_database_unreachable_at_startup_is_unready_until_it_answers_with_the_current_schema()
    {
        using AcmeServerHarness harness = Harness().WithDatabaseDownAtStart();
        harness.DatabaseSize.UsedBytes = 250;
        using HttpClient client = harness.CreateClient();

        AcmeResponse down = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Contains(
            $$""""database":{"status":"unhealthy","detail":"{{SchemaUnchecked}} The database has not been measured yet; the first background cycle measures it."}"""",
            down.Body);
        Assert.Single(Logged(harness, LogLevel.Error));

        // The database is measured meanwhile, and the schema is still not checked.
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        AcmeResponse stillDown = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Contains(
            $$""""database":{"status":"unhealthy","level":"normal","usedBytes":250,"limitBytes":1000,"percentage":25,"measuredAt":"2026-03-01T12:00:00Z","detail":"{{SchemaUnchecked}}"}"""",
            stillDown.Body);
        Assert.Empty(Logged(harness, LogLevel.Information));

        harness.DatabaseOutage.IsDown = false;
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        AcmeResponse up = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Contains(
            """"database":{"status":"healthy","level":"normal","usedBytes":250,"limitBytes":1000,"percentage":25,"measuredAt":"2026-03-01T12:00:00Z"}"""",
            up.Body);
        LogCaptureEntry confirmed = Assert.Single(Logged(harness, LogLevel.Information));
        Assert.StartsWith("The database has answered, and its schema is confirmed: ", confirmed.Message, StringComparison.Ordinal);
        Assert.False(harness.Services.GetRequiredService<IHostApplicationLifetime>().ApplicationStopping.IsCancellationRequested);
    }

    [Fact]
    public async Task A_mismatch_found_once_the_database_answers_stops_the_ACME_Server_as_the_startup_refusal_would()
    {
        using AcmeServerHarness harness = Harness().WithSchemaRecordedAs(FromTheFuture).WithDatabaseDownAtStart();
        using HttpClient client = harness.CreateClient();
        IHostApplicationLifetime lifetime = harness.Services.GetRequiredService<IHostApplicationLifetime>();
        DatabaseSchemaCheck check = harness.Services.GetRequiredService<DatabaseSchemaCheck>();
        DatabaseSchemaWorkUnit unit = harness.Services.GetServices<IBackgroundWorkUnit>().OfType<DatabaseSchemaWorkUnit>().Single();

        // Still down: asked again, and nothing is decided.
        Assert.Equal(BackgroundWorkUnitRun.Ran, await unit.RunAsync(TestContext.Current.CancellationToken));
        Assert.False(lifetime.ApplicationStopping.IsCancellationRequested);

        harness.DatabaseOutage.IsDown = false;
        Assert.Equal(BackgroundWorkUnitRun.Ran, await unit.RunAsync(TestContext.Current.CancellationToken));

        Assert.True(lifetime.ApplicationStopping.IsCancellationRequested);
        InvalidOperationException refusal = Assert.Throws<InvalidOperationException>(check.ThrowIfRefused);
        Assert.Contains("newer than these binaries", refusal.Message);
        LogCaptureEntry critical = Assert.Single(Logged(harness, LogLevel.Critical));
        Assert.Equal("The ACME Server does not run against this database: " + refusal.Message, critical.Message);
        Assert.Empty(Logged(harness, LogLevel.Information));

        // Once refused, nothing is asked again.
        Assert.Equal(BackgroundWorkUnitRun.NotDue, await unit.RunAsync(TestContext.Current.CancellationToken));
        Assert.Single(Logged(harness, LogLevel.Critical));

        // The host stops on its own; the test lets it finish before disposing it.
        TaskCompletionSource stopped = new(TaskCreationOptions.RunContinuationsAsynchronously);
        using CancellationTokenRegistration registration = lifetime.ApplicationStopped.Register(stopped.SetResult);
        await stopped.Task.WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task The_cycle_in_which_the_database_answers_with_the_current_schema_ran_the_unit_and_the_next_one_does_not()
    {
        using AcmeServerHarness harness = Harness().WithDatabaseDownAtStart();
        using HttpClient client = harness.CreateClient();
        DatabaseSchemaWorkUnit unit = harness.Services.GetServices<IBackgroundWorkUnit>().OfType<DatabaseSchemaWorkUnit>().Single();

        harness.DatabaseOutage.IsDown = false;

        Assert.Equal(BackgroundWorkUnitRun.Ran, await unit.RunAsync(TestContext.Current.CancellationToken));
        Assert.Single(Logged(harness, LogLevel.Information));
        Assert.Equal(BackgroundWorkUnitRun.NotDue, await unit.RunAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_schema_confirmed_at_startup_is_not_asked_again()
    {
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();
        DatabaseSchemaCheck check = harness.Services.GetRequiredService<DatabaseSchemaCheck>();

        // A later change of the recorded schema would be a mismatch if anything looked again.
        using (IServiceScope scope = harness.Services.CreateScope())
        {
            TestDatabaseConnection.RecordSchemaAs(scope.ServiceProvider.GetRequiredService<AcmeDbContext>(), [FromTheFuture]);
        }

        BackgroundCycleReport report = await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        Assert.Contains(report.Outcomes, outcome => outcome.Name == "Database schema" && outcome.Failure is null && !outcome.Ran);
        Assert.False(harness.Services.GetRequiredService<IHostApplicationLifetime>().ApplicationStopping.IsCancellationRequested);
        Assert.Empty(Logged(harness, LogLevel.Critical));
        Assert.Null(Record.Exception(check.ThrowIfRefused));
        Assert.False(check.IsUnanswered);
        // The start said what it found, once.
        Assert.StartsWith(
            "The database's schema is current: all ",
            Assert.Single(Logged(harness, LogLevel.Information)).Message,
            StringComparison.Ordinal);
    }

    [Fact]
    public void A_mismatch_at_startup_still_refuses_the_start_and_writes_the_same_Critical_line()
    {
        using AcmeServerHarness harness = Harness().WithSchemaRecordedAs();

        InvalidOperationException failure = Assert.Throws<InvalidOperationException>(harness.CreateClient);

        Assert.Contains("The database has no ACME Server schema", failure.Message);
        LogCaptureEntry critical = Assert.Single(Logged(harness, LogLevel.Critical));
        Assert.Equal("The ACME Server does not run against this database: " + failure.Message, critical.Message);
    }
}
