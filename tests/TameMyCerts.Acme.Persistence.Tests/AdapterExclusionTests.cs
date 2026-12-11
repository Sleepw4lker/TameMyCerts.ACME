using System.Diagnostics.CodeAnalysis;
using System.Reflection;
using TameMyCerts.Acme.Persistence.Capacity;
using TameMyCerts.Acme.Persistence.Schema;
using TameMyCerts.Acme.Persistence.SqlServer;

namespace TameMyCerts.Acme.Persistence.Tests;

/// <summary>
/// Which types in the persistence assembly are exempt from the coverage floor, listed by name.
/// </summary>
/// <remarks>
/// ADR 0010 puts the floor at 100% branch coverage of everything above the adapter layer, and
/// exempts adapters because they contain no logic. The assertion is on the whole set, so that
/// adding an exemption means changing this test, in a diff a reviewer sees.
/// </remarks>
public sealed class AdapterExclusionTests
{
    private static readonly HashSet<Type> s_exempt =
    [
        // Runs the database definition's statements over SqlClient; the definition is covered.
        typeof(SqlServerDatabaseProvisioner),

        // One catalog query; what is done with the measurement is covered.
        typeof(SqlServerDatabaseSizeProbe),

        // Takes and releases one application lock over SqlClient; the cycle that asks for it is covered.
        typeof(SqlServerWorkUnitLock),

        // Two calls into EF Core's migrator; the comparison they feed is covered.
        typeof(DatabaseSchema),

        // Hands dotnet ef a context at design time and is never in a deployment.
        typeof(DesignTimeAcmeDbContextFactory),
    ];

    [Fact]
    public void Only_the_listed_types_are_exempt_from_the_coverage_floor()
    {
        // Only our own types: a coverage run instruments the assembly and injects tracker types
        // of its own, which carry the same attribute.
        IEnumerable<Type> excluded = typeof(AcmeDbContext).Assembly
            .GetTypes()
            .Where(type => type.Namespace?.StartsWith("TameMyCerts.Acme.", StringComparison.Ordinal) is true)
            .Where(type => !type.IsNested)
            .Where(type => type.GetCustomAttribute<ExcludeFromCodeCoverageAttribute>() is not null);

        Assert.Equal(s_exempt, excluded.ToHashSet());
    }
}
