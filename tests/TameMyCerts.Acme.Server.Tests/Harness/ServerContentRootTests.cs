using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;

namespace TameMyCerts.Acme.Server.Tests.Harness;

/// <summary>
/// The server under test starts from the working tree its tests run in, not from wherever the tests
/// were built: the lab's ElevatedTiers phase runs binaries a CI runner built.
/// </summary>
public sealed class ServerContentRootTests
{
    [Fact]
    public void The_content_root_is_the_server_project_in_the_working_tree_the_tests_run_in()
    {
        using AcmeServerHarness harness = new();

        IWebHostEnvironment environment = harness.Services.GetRequiredService<IWebHostEnvironment>();

        Assert.Equal(
            Path.TrimEndingDirectorySeparator(Path.Combine(WorkingTree.Root, "src", "TameMyCerts.Acme.Server")),
            Path.TrimEndingDirectorySeparator(environment.ContentRootPath));
        Assert.True(File.Exists(Path.Combine(environment.ContentRootPath, "appsettings.json")));
    }
}
