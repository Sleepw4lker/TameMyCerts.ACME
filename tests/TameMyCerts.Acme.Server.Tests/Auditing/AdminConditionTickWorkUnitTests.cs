using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.Composition;
using TameMyCerts.Acme.Server.Issuance;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Auditing;

/// <summary>
/// One background work unit has every Admin Event condition tracker apply its policy, immediately
/// before the flood control's flush, so that a condition time has ended is cleared before the flush
/// would repeat it (ADR 0009).
/// </summary>
public sealed class AdminConditionTickWorkUnitTests
{
    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(2026, 12, 5, 8, 0, 0, TimeSpan.Zero));
    private readonly FakeAdminEventSink _sink = new();
    private readonly AdminConditionTrackers _conditions;

    public AdminConditionTickWorkUnitTests() =>
        _conditions = new AdminConditionTrackers(new AdminEventFloodControl(_sink, _clock, NullLogger<AdminEventFloodControl>.Instance), _clock);

    [Fact]
    public async Task Ticks_every_tracker_and_runs_only_when_one_had_anything_to_do()
    {
        AdminConditionTickWorkUnit unit = new(_conditions);
        AdminConditionTracker tracker = _conditions.Track(
            AdminConditionPolicy.ClearAfterQuietPeriod(TimeSpan.FromHours(24), AdminConditionCount.SinceBeginning),
            StringComparer.Ordinal,
            AdminEvents.DatabaseBusy);
        tracker.Occurred(
            new AdminConditionFact(DatabaseBusyMonitor.Condition),
            _ => new AdminConditionEvent(AdminEvents.DatabaseBusy, "-", [], ["1", "busy"]),
            _ => new AdminConditionEvent(AdminEvents.DatabaseNoLongerBusy, "-", [], ["1"]));

        Assert.Equal(BackgroundWorkUnitRun.NotDue, await unit.RunAsync(CancellationToken.None));

        _clock.Advance(TimeSpan.FromHours(24));

        Assert.Equal(BackgroundWorkUnitRun.Ran, await unit.RunAsync(CancellationToken.None));
        Assert.Equal(AdminEvents.DatabaseNoLongerBusy.Id, _sink.Written[^1].Id);
        Assert.Equal("Admin Event conditions", unit.Name);
    }

    // An exception type that stops recurring makes no request that could clear its condition; the
    // background cycle clears it once a day passes without it (ADR 0009).

    [Fact]
    public async Task Clears_an_unhandled_exception_type_once_a_day_has_passed_without_it_and_is_not_due_before()
    {
        AdminConditionTickWorkUnit unit = new(_conditions);
        UnhandledExceptionReporter reporter = new(_conditions);
        reporter.Report(new InvalidOperationException("broken"), UnhandledExceptionReporter.RequestOperation, "c1");

        Assert.Equal(BackgroundWorkUnitRun.NotDue, await unit.RunAsync(CancellationToken.None));

        _clock.Advance(UnhandledExceptionReporter.QuietPeriod);

        Assert.Equal(BackgroundWorkUnitRun.Ran, await unit.RunAsync(CancellationToken.None));
        Assert.Equal(AdminEvents.UnhandledExceptionsSubsided.Id, _sink.Written[^1].Id);
    }

    // A client that keeps failing and then falls silent, its host retired, makes no request that could
    // clear its condition; the background cycle ages it out instead (ADR 0009).

    [Fact]
    public async Task Ages_out_the_conditions_of_a_client_that_keeps_failing_once_an_interval_has_passed_and_is_not_due_before()
    {
        AdminConditionTickWorkUnit unit = new(_conditions);
        ClientFailureMonitor monitor = new(_conditions);
        Identifier identifier = new(IdentifierType.Dns, "www.example.test");
        ChallengeError error = new("urn:ietf:params:acme:error:connection", "Connection refused.");

        for (int attempt = 0; attempt < ClientFailureMonitor.FailuresInARow; attempt++)
        {
            monitor.ValidationFailed("account", "thumbprint", identifier, "http-01", error, targetRefused: false, "correlation");
        }

        Assert.Equal(BackgroundWorkUnitRun.NotDue, await unit.RunAsync(CancellationToken.None));

        _clock.Advance(ClientFailureMonitor.ForgetAfter);

        Assert.Equal(BackgroundWorkUnitRun.Ran, await unit.RunAsync(CancellationToken.None));
        Assert.Equal(AdminEvents.ClientFailureCleared.Id, _sink.Written[^1].Id);
    }

    [Fact]
    public async Task A_raise_the_channel_refused_is_tried_once_per_background_cycle_not_once_per_unit_that_ticks()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = new();
        harness.AdminEventSink.ThrowOnWrite = new InvalidOperationException("The channel is disabled.");
        harness.Services.GetRequiredService<CertificationAuthorityDenialMonitor>().RecordDenial(
            "CONTOSO-ISSUING-CA", "AcmeWebServer", CertificationAuthorityDenialMonitor.UnsupportedCertificateType, "Not supported", "account-1", "order-1");
        harness.Services.GetRequiredService<CertificationAuthorityAnswerMonitor>().Record(
            AdminEvents.CertificationAuthorityHeldCertificateDiffers, "CONTOSO-ISSUING-CA", "AcmeWebServer", 4711, 0, "Another certificate", "order-1");
        int denialsTried = harness.AdminEventSink.Refused.Count(refused => refused.Id == AdminEvents.CertificationAuthorityDenyingRequests.Id);
        int answersTried = harness.AdminEventSink.Refused.Count(refused => refused.Id == AdminEvents.CertificationAuthorityHeldCertificateDiffers.Id);

        await harness.RunBackgroundCycleAsync(cancellationToken);

        Assert.Equal(denialsTried + 1, harness.AdminEventSink.Refused.Count(refused => refused.Id == AdminEvents.CertificationAuthorityDenyingRequests.Id));
        Assert.Equal(answersTried + 1, harness.AdminEventSink.Refused.Count(refused => refused.Id == AdminEvents.CertificationAuthorityHeldCertificateDiffers.Id));
    }

    [Fact]
    public void A_deployment_ticks_the_condition_trackers_immediately_before_the_flood_control_s_flush()
    {
        ServiceCollection services = new();

        services.AddAcmeServer(new ConfigurationBuilder().Build());

        List<Type?> units = [.. services.Where(descriptor => descriptor.ServiceType == typeof(IBackgroundWorkUnit)).Select(descriptor => descriptor.ImplementationType)];
        Assert.Equal(units.IndexOf(typeof(AdminEventSuppressionWorkUnit)) - 1, units.IndexOf(typeof(AdminConditionTickWorkUnit)));
        Assert.Single(services, descriptor => descriptor.ServiceType == typeof(AdminConditionTrackers) && descriptor.Lifetime == ServiceLifetime.Singleton);
    }
}
