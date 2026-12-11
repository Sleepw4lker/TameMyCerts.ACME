using System.Diagnostics.CodeAnalysis;
using System.Reflection;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// Which types in the Validation engine are exempt from the coverage floor, listed by name.
/// </summary>
/// <remarks>
/// ADR 0010 puts the floor at 100% branch coverage of everything above the adapter layer, and
/// exempts adapters because they contain no logic. The assertion is on the whole set, so that
/// adding an exemption means changing this test, in a diff a reviewer sees — and so that an
/// adapter which grows logic is noticed when its exemption is questioned.
/// </remarks>
public sealed class AdapterExclusionTests
{
    private static readonly HashSet<Type> s_exempt =
    [
        // Sends a DNS question, through DnsClient.NET or over a connection of its own, and hands back the answer. Decides nothing.
        typeof(DnsClientResolver),

        // Fetches a URL with an HttpClient whose policy is decided, and covered, elsewhere.
        typeof(OutboundHttpProbe),

        // Opens that fetch's connection to an address this assembly already judged. Chooses nothing.
        typeof(PinnedAddressConnector),

        // Asks the platform what a name resolves to. Judges none of the answers.
        typeof(PlatformAddressResolver),

        // Reads the host's interface addresses and holds them briefly. Judges none of them.
        typeof(PlatformHostAddressSource),

        // Asks the platform which DNS domain the host is a member of. Judges nothing.
        typeof(PlatformHostDomainName),

        // Completes one TLS handshake with options that are decided, and covered, elsewhere.
        typeof(TlsAlpnProbe),
    ];

    [Fact]
    public void Only_the_listed_types_are_exempt_from_the_coverage_floor()
    {
        IEnumerable<Type> excluded = typeof(DnsClientResolver).Assembly
            .GetTypes()
            .Where(type => type.Namespace?.StartsWith("TameMyCerts.Acme.", StringComparison.Ordinal) is true)
            .Where(type => !type.IsNested)
            .Where(type => type.GetCustomAttribute<ExcludeFromCodeCoverageAttribute>() is not null);

        Assert.Equal(s_exempt, excluded.ToHashSet());
    }
}
