using System.Diagnostics.CodeAnalysis;
using System.Reflection;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.Health;
using TameMyCerts.Acme.Server.Hosting;

namespace TameMyCerts.Acme.Server.Tests;

/// <summary>
/// Which types in the ACME Server are exempt from the coverage floor, listed by name.
/// </summary>
/// <remarks>
/// ADR 0010 puts the floor at 100% branch coverage of everything above the adapter layer, and
/// exempts adapters because they contain no logic. The risk is not a forgotten attribute — that
/// shows up as a coverage failure. It is a new attribute added to make a coverage failure go away,
/// which lowers the bar silently. So the assertion is on the whole set: adding an exemption means
/// changing this test, in a diff a reviewer sees.
/// </remarks>
public sealed class AdapterExclusionTests
{
    private static readonly HashSet<Type> s_exempt =
    [
        // Schedules the background cycle. Decides nothing; the cycle itself is covered.
        typeof(BackgroundCycleHostedService),

        // Schedules the discovery cycle. Decides nothing; the cycle itself is covered.
        typeof(DiscoveryCycleHostedService),

        // Starts the Validation engine's loop. Decides nothing; the loop itself is covered.
        typeof(ValidationHostedService),

        // Asks the Event Log service whether the audit channel is registered; a fake stands in for it.
        typeof(EventLogAuditChannelRegistration),

        // Registers the audit channel's provider and writes events through advapi32; a fake stands in for it.
        typeof(EtwAuditEventTransport),

        // Makes a TLS handshake to this host's own HTTPS binding to read its certificate; a fake stands in for it.
        typeof(LoopbackHttpsCertificateReader),
    ];

    [Fact]
    public void Only_the_listed_types_are_exempt_from_the_coverage_floor()
    {
        // Only our own types: a coverage run instruments the assembly and injects tracker types
        // of its own, which carry the same attribute.
        IEnumerable<Type> excluded = typeof(BackgroundCycleHostedService).Assembly
            .GetTypes()
            .Where(type => type.Namespace?.StartsWith("TameMyCerts.Acme.", StringComparison.Ordinal) is true)
            .Where(type => !type.IsNested)
            .Where(type => type.GetCustomAttribute<ExcludeFromCodeCoverageAttribute>() is not null);

        Assert.Equal(s_exempt, excluded.ToHashSet());
    }
}
