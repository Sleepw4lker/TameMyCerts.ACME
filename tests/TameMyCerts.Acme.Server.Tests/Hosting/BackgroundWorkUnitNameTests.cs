using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Hosting;

/// <summary>
/// Each work unit a deployment runs reports under its own name, once a cycle: the name is what the
/// Diagnostic Log, Admin Event 6505 and a test's report say about a unit that failed, so a unit that
/// lost its name, or its registration, would go unnoticed.
/// </summary>
public sealed class BackgroundWorkUnitNameTests
{
    [Theory]
    [InlineData("Admin Event discovery conditions")]
    [InlineData("Admin Event service conditions")]
    [InlineData("Administration library check")]
    [InlineData("Discovery cycle watchdog")]
    [InlineData("HTTPS certificate expiry")]
    [InlineData("Issued keys")]
    [InlineData("Manual certificate action summary")]
    [InlineData("Request Agent Certificates")]
    [InlineData("Validation egress")]
    [InlineData("Validation engine watchdog")]
    public async Task A_work_unit_reports_under_its_own_name_once_a_cycle(string name)
    {
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer"));

        BackgroundCycleReport report = await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        Assert.Single(report.Outcomes, outcome => outcome.Name == name);
    }
}
