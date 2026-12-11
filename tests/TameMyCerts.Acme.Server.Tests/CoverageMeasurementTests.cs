namespace TameMyCerts.Acme.Server.Tests;

/// <summary>
/// What build/Measure-Coverage.ps1 needs to find beside these tests to instrument them in seconds
/// rather than minutes (#1561). The reason is in tests/Directory.Build.props.
/// </summary>
public sealed class CoverageMeasurementTests
{
    [Fact]
    public void The_logging_abstractions_lie_beside_the_tests_for_coverlet_to_resolve_LogLevel_there() =>
        Assert.True(File.Exists(Path.Combine(AppContext.BaseDirectory, "Microsoft.Extensions.Logging.Abstractions.dll")));
}
