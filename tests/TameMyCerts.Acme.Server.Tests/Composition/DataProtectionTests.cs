using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Server.Composition;

namespace TameMyCerts.Acme.Server.Tests.Composition;

/// <summary>
/// Nothing in the ACME Server depends on the framework's data protection (ADR 0030).
/// </summary>
/// <remarks>
/// <para>
/// Under IIS its keys are held in memory and lost when the application pool recycles, so anything
/// built on them works until the first recycle and then does not — silently, and for one worker at a
/// time during an overlapped recycle, which is the worst shape a bug can have.
/// </para>
/// <para>
/// The composition root is asked rather than the installation folder. Those assemblies are part of
/// the shared framework, so they are never in the published output whether the application uses them
/// or not, and a test that looked for files there would pass for the wrong reason.
/// </para>
/// </remarks>
public sealed class DataProtectionTests
{
    [Fact]
    public void Nothing_in_the_composition_root_depends_on_framework_data_protection()
    {
        ServiceCollection services = new();
        services.AddAcmeServer(new ConfigurationBuilder().Build());

        IEnumerable<string> dataProtection = services
            .SelectMany(descriptor => (Type?[])[descriptor.ServiceType, descriptor.ImplementationType])
            .Where(type => type?.Namespace?.Contains("DataProtection", StringComparison.Ordinal) is true)
            .Select(type => type!.FullName!)
            .Distinct();

        Assert.Empty(dataProtection);
    }
}
