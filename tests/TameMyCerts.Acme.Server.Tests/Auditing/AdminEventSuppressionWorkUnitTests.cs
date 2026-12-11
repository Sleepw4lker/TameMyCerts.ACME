using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.Tests.Fakes;

namespace TameMyCerts.Acme.Server.Tests.Auditing;

/// <summary>
/// The summary of what the cap held back is written when the hour ends, by the background cycle,
/// not whenever the next Admin Event happens to come (ADR 0009).
/// </summary>
public sealed class AdminEventSuppressionWorkUnitTests
{
    private static readonly AdminEventDefinition s_occurs = new(6004, "SomethingOccurred", AdminEventLevel.Error, []);

    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(2026, 12, 5, 8, 0, 0, TimeSpan.Zero));
    private readonly FakeAdminEventSink _sink = new();
    private readonly AdminEventFloodControl _floodControl;

    public AdminEventSuppressionWorkUnitTests() =>
        _floodControl = new AdminEventFloodControl(_sink, _clock, NullLogger<AdminEventFloodControl>.Instance);

    [Fact]
    public async Task Writes_the_summary_once_the_window_that_held_events_back_is_over()
    {
        AdminEventSuppressionWorkUnit unit = new(_floodControl);

        for (int index = 0; index <= AdminEventFloodControl.CapPerWindow; index++)
        {
            _floodControl.Occur(s_occurs.Create(AdminEventEnvelope.ForOccurrence($"certificate/{index}", _clock.GetUtcNow(), "-")));
        }

        Assert.Equal(BackgroundWorkUnitRun.NotDue, await unit.RunAsync(CancellationToken.None));

        _clock.Advance(AdminEventFloodControl.CapWindow);

        Assert.Equal(BackgroundWorkUnitRun.Ran, await unit.RunAsync(CancellationToken.None));
        Assert.Equal(AdminEvents.AdminEventsSuppressed.Id, _sink.Written[^1].Id);
        Assert.Equal("Admin Event suppression summary", unit.Name);
    }
}
