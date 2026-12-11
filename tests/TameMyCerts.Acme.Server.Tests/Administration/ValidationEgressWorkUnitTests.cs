using System.Net;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Server.Administration;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Validation;

namespace TameMyCerts.Acme.Server.Tests.Administration;

/// <summary>
/// Validation that stops altogether makes no attempt that could measure the egress conditions it
/// raised; the background cycle measures the window instead, and clears each condition a full
/// window found nothing of (ADR 0009).
/// </summary>
public sealed class ValidationEgressWorkUnitTests
{
    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(2026, 12, 6, 8, 0, 0, TimeSpan.Zero));
    private readonly FakeAdminEventSink _sink = new();
    private readonly ValidationEgressMonitor _monitor;

    public ValidationEgressWorkUnitTests() =>
        _monitor = new ValidationEgressMonitor(
            new AdminConditionTrackers(new AdminEventFloodControl(_sink, _clock, NullLogger<AdminEventFloodControl>.Instance), _clock),
            _clock,
            NullLogger<ValidationEgressMonitor>.Instance);

    [Fact]
    public async Task Clears_a_condition_once_a_full_window_has_passed_without_an_attempt()
    {
        ValidationEgressWorkUnit unit = new(_monitor);

        foreach ((string account, string address) in new[] { ("a", "192.0.2.10"), ("b", "198.51.100.10"), ("c", "203.0.113.10") })
        {
            ChallengeValidationOutcome timedOut = ChallengeValidationOutcome.Failure(AcmeProblemTypes.Connection, "detail") with
            {
                Class = ValidationAttemptClass.ConnectTimeout,
                Address = IPAddress.Parse(address),
            };

            _monitor.Record(new ValidationAttemptRecord("challenge-" + account, "http-01", account, "authz-" + account, "www.example.test", timedOut, "correlation"));
        }

        Assert.Equal(BackgroundWorkUnitRun.Ran, await unit.RunAsync(CancellationToken.None));
        Assert.Equal([AdminEvents.ValidationConnectionsFailing.Id], _sink.Written.Select(adminEvent => adminEvent.Id));

        _clock.Advance(ValidationEgressMonitor.Window);

        Assert.Equal(BackgroundWorkUnitRun.Ran, await unit.RunAsync(CancellationToken.None));
        Assert.Equal(AdminEvents.ValidationConnectionsRestored.Id, _sink.Written[^1].Id);
        Assert.Equal(ValidationEgressMonitor.Resolutions.NothingMeasured, _sink.Written[^1].Field(AdminFieldNames.Resolution));
        Assert.Equal("Validation egress", unit.Name);
    }
}
