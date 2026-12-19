using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// The DNS resolver self-probe as a background work unit; what it reports is proved through the
/// hosted ACME Server, in the server's own tests.
/// </summary>
public sealed class ResolverSelfProbeWorkUnitTests
{
    [Fact]
    public void The_unit_is_named_for_the_background_cycle_s_report()
    {
        FakeTimeProvider clock = new();
        ResolverSelfProbeWorkUnit unit = new(
            new StubResolver(),
            new NoDomain(),
            new AdminConditionTrackers(new AdminEventFloodControl(new FakeAdminEventSink(), clock, NullLogger<AdminEventFloodControl>.Instance), clock),
            new CorrelationContext(NullLogger<CorrelationContext>.Instance),
            clock);

        Assert.Equal("DNS resolver self-probe", unit.Name);
    }

    private sealed class NoDomain : IHostDomainName
    {
        public string? DomainName => null;
    }
}
