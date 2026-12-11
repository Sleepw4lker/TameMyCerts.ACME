using System.Net;
using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Hosting;

/// <summary>
/// The database maintenance units run on one node of a farm at a time, under an application lock
/// named for the unit; the cheap per-node measurements run on every node.
/// </summary>
public sealed class FarmExclusiveWorkUnitTests
{
    [Fact]
    public async Task The_database_maintenance_units_and_nothing_else_are_farm_exclusive()
    {
        using AcmeServerHarness harness = new();
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();

        IEnumerable<string> exclusive = scope.ServiceProvider
            .GetServices<IBackgroundWorkUnit>()
            .OfType<IFarmExclusiveWorkUnit>()
            .Select(unit => unit.Name);

        Assert.Equal(
            ["Orphaned submissions", "Certificate cache expiry", "Retention", "Certificate renewal"],
            exclusive);
    }

    [Fact]
    public async Task Retention_sits_out_a_cycle_while_another_node_holds_its_lock_and_sweeps_once_it_is_released()
    {
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.NewOrderAsync(
            """{"identifiers":[{"type":"dns","value":"www.example.test"}]}""",
            TestContext.Current.CancellationToken);

        // Invalid two hours on, and due to be swept a day after that.
        harness.Clock.Advance(TimeSpan.FromHours(26));
        harness.WorkUnitLock.HoldElsewhere("TameMyCerts.Acme.Retention");
        BackgroundCycleReport heldElsewhere = await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse stillThere = await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken);

        harness.WorkUnitLock.ReleaseElsewhere("TameMyCerts.Acme.Retention");
        BackgroundCycleReport released = await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse gone = await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken);

        BackgroundWorkUnitOutcome satOut = Assert.Single(heldElsewhere.Outcomes, outcome => outcome.Name == "Retention");
        Assert.False(satOut.Ran);
        Assert.True(satOut.Succeeded);
        Assert.Equal(HttpStatusCode.OK, stillThere.StatusCode);
        Assert.True(Assert.Single(released.Outcomes, outcome => outcome.Name == "Retention").Ran);
        Assert.Equal(HttpStatusCode.NotFound, gone.StatusCode);
        Assert.Empty(harness.WorkUnitLock.Held);
    }
}
