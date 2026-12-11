using System.Diagnostics.CodeAnalysis;
using System.Reflection;

namespace TameMyCerts.Acme.Deployment.Tests;

/// <summary>
/// Which types in the deployment tool are exempt from the coverage floor, listed by name.
/// </summary>
/// <remarks>
/// ADR 0010 puts the floor at 100% branch coverage of everything above the adapter layer, and
/// exempts adapters because they contain no logic. The assertion is on the whole set, so that
/// adding an exemption means changing this test, in a diff a reviewer sees. Four exemptions here and
/// no more: every decision the installer's steps take is above them.
/// </remarks>
public sealed class AdapterExclusionTests
{
    private static readonly HashSet<Type> s_exempt =
    [
        // Runs the definitions' statements over SqlClient and EF Core's migrator.
        typeof(SqlServerDeploymentTarget),

        // One call to the operating system for the domain the computer is joined to (ADR 0069).
        typeof(DeploymentRunner).Assembly.GetType("TameMyCerts.Acme.Deployment.ComputerDomain")!,

        // Opens a directory without following a reparse point, and reads and writes its security
        // through that handle (#837).
        typeof(DeploymentRunner).Assembly.GetType("TameMyCerts.Acme.Deployment.DirectoryHandle")!,

        // The composition root, which reaches nothing without a real SQL Server.
        typeof(DeploymentRunner).Assembly.GetType("TameMyCerts.Acme.Deployment.Program")!,
    ];

    [Fact]
    public void Only_the_listed_types_are_exempt_from_the_coverage_floor()
    {
        // Only our own types: a coverage run instruments the assembly and injects tracker types
        // of its own, which carry the same attribute.
        IEnumerable<Type> excluded = typeof(DeploymentRunner).Assembly
            .GetTypes()
            .Where(type => type.Namespace?.StartsWith("TameMyCerts.Acme.", StringComparison.Ordinal) is true)
            .Where(type => !type.IsNested)
            .Where(type => type.GetCustomAttribute<ExcludeFromCodeCoverageAttribute>() is not null);

        Assert.Equal(s_exempt, excluded.ToHashSet());
    }
}
