using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Server.Composition;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Composition;

/// <summary>
/// Settings read once, at startup, stay as they were validated for the life of the process: a
/// consumer resolved after an edit of the file is handed the reading the start validated, not
/// one bound from the file as it stands then.
/// </summary>
public sealed class StartupOptionsTests
{
    [Fact]
    public async Task A_consumer_resolved_after_an_edit_gets_the_settings_the_start_validated()
    {
        IConfigurationRoot configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Acme:BaseUrl"] = AcmeServerHarness.BaseUrl,
                ["Acme:ConnectionString"] = "Server=(local);Database=TameMyCertsAcme;Integrated Security=true;Encrypt=true",
            })
            .Build();
        ServiceCollection services = new();
        services.AddAcmeServer(configuration);
        await using ServiceProvider provider = services.BuildServiceProvider();
        AcmeServerOptions validated = provider.GetRequiredService<IOptionsMonitor<AcmeServerOptions>>().CurrentValue;
        configuration["Acme:BaseUrl"] = "https://edited.example.test";

        AcmeServerOptions late = provider.GetRequiredService<IOptions<AcmeServerOptions>>().Value;

        Assert.Same(validated, late);
        Assert.Equal(AcmeServerHarness.BaseUrl, late.BaseUrl);
    }
}
