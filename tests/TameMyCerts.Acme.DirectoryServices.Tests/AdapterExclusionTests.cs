using System.Diagnostics.CodeAnalysis;
using System.Reflection;
using TameMyCerts.Acme.DirectoryServices.Discovery;

namespace TameMyCerts.Acme.DirectoryServices.Tests;

/// <summary>
/// Which types in the directory-services project are exempt from the coverage floor, listed by
/// name.
/// </summary>
/// <remarks>
/// ADR 0010 puts the floor at 100% branch coverage of everything above the adapter layer, and
/// exempts adapters because they contain no logic. This project holds both: the LDAP and token
/// adapters, and the discovery logic above them, which is covered. The assertion is on the whole
/// set, so that adding an exemption means changing this test, in a diff a reviewer sees.
/// </remarks>
public sealed class AdapterExclusionTests
{
    private static readonly HashSet<Type> s_exempt =
    [
        // Speaks LDAP. Every decision about what it returns is made above it.
        typeof(LdapActiveDirectoryReader),

        // Reads the process token.
        typeof(WindowsEnrollmentIdentityToken),
    ];

    [Fact]
    public void Only_the_listed_types_are_exempt_from_the_coverage_floor()
    {
        // Only our own types: a coverage run instruments the assembly and injects tracker types
        // of its own, which carry the same attribute.
        IEnumerable<Type> excluded = typeof(DiscoveredCertificationAuthorityCatalog).Assembly
            .GetTypes()
            .Where(type => type.Namespace?.StartsWith("TameMyCerts.Acme.", StringComparison.Ordinal) is true)
            .Where(type => !type.IsNested)
            .Where(type => type.GetCustomAttribute<ExcludeFromCodeCoverageAttribute>() is not null);

        Assert.Equal(s_exempt, excluded.ToHashSet());
    }
}
