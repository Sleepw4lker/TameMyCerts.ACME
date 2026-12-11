using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Validation;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// A client that answers a Challenge does not wait for the next tick of the Validation engine: the
/// answer wakes it, so that the first attempt starts on the next free worker.
/// </summary>
public sealed class ChallengeAnswerWakeTests
{
    private const string DnsName = "www.example.test";

    private static async Task<bool> IsWokenAsync(AcmeServerHarness harness)
    {
        using CancellationTokenSource timeout = new();
        Task waiting = harness.Services.GetRequiredService<ValidationWake>().WaitAsync(timeout.Token);

        if (waiting.IsCompleted)
        {
            await waiting;

            return true;
        }

        await timeout.CancelAsync();

        return false;
    }

    private static AcmeServerHarness Harness() => new AcmeServerHarness().WithCertificationAuthority(
        "CONTOSO-ISSUING-CA",
        new CertificateTemplateSpec("AcmeWebServer"));

    [Fact]
    public async Task Answering_a_Challenge_wakes_the_Validation_engine()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await client.StartHttpChallengeAsync(DnsName, TestContext.Current.CancellationToken);

        Assert.True(await IsWokenAsync(harness));
    }

    [Fact]
    public async Task Reading_a_Challenge_does_not_wake_the_Validation_engine()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge challenge = await client.StartHttpChallengeAsync(DnsName, TestContext.Current.CancellationToken);

        Assert.True(await IsWokenAsync(harness));
        await client.PostAsync(challenge.Url, "", TestContext.Current.CancellationToken);

        Assert.False(await IsWokenAsync(harness));
    }

    [Fact]
    public async Task Answering_a_Challenge_again_while_it_is_processing_wakes_nothing()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge challenge = await client.StartHttpChallengeAsync(DnsName, TestContext.Current.CancellationToken);
        Assert.True(await IsWokenAsync(harness));
        await client.PostAsync(challenge.Url, "{}", TestContext.Current.CancellationToken);

        Assert.False(await IsWokenAsync(harness));
    }
}
