using System.Diagnostics.CodeAnalysis;
using System.Reflection;
using TameMyCerts.Acme.CertificationAuthority.Interop;

namespace TameMyCerts.Acme.CertificationAuthority.Tests;

/// <summary>
/// Which types in the Certification Authority project are exempt from the coverage floor, listed
/// by name.
/// </summary>
/// <remarks>
/// ADR 0010 puts the floor at 100% branch coverage of everything above the adapter layer, and
/// exempts adapters because they contain no logic. This project holds both: the COM adapter, and
/// the translation above it, which is covered against a fake of the seam. The assertion is on the
/// whole set, so that adding an exemption means changing this test, in a diff a reviewer sees.
/// </remarks>
public sealed class AdapterExclusionTests
{
    private static readonly HashSet<Type> s_exempt =
    [
        // Speaks COM. Every decision about what it returns is made above it.
        typeof(ComCertificationAuthorityInterop),

        // Reads the host's certificate store and signs with a private key held there. Which
        // certificate signs is decided above it, by RequestAgentCertificateSelection.
        typeof(WindowsRequestAgentCertificateStore),

        // Asks the platform whether it can verify an ML-DSA signature. What that answer makes
        // Servable is decided above it, by Servability.
        typeof(PlatformKeyAlgorithmSupport),
    ];

    [Fact]
    public void Only_the_listed_types_are_exempt_from_the_coverage_floor()
    {
        // Only our own types: a coverage run instruments the assembly and injects tracker types
        // of its own, which carry the same attribute.
        IEnumerable<Type> excluded = typeof(CertificationAuthorityClient).Assembly
            .GetTypes()
            .Where(type => type.Namespace?.StartsWith("TameMyCerts.Acme.", StringComparison.Ordinal) is true)
            .Where(type => !type.IsNested)
            .Where(type => type.GetCustomAttribute<ExcludeFromCodeCoverageAttribute>() is not null);

        Assert.Equal(s_exempt, excluded.ToHashSet());
    }
}
