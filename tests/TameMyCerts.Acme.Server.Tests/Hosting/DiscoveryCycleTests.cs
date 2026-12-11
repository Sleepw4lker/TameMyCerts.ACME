using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Hosting;

/// <summary>
/// A Certification Authority that does not answer holds its probe until the call's deadline. That
/// must cost Validation nothing and must not hold up the verdict on the other Certification
/// Authorities, which is why the probes run in the discovery cycle, side by side (ADR 0005).
/// </summary>
public sealed class DiscoveryCycleTests
{
    private const string DnsName = "www.example.test";
    private const string Contoso = "CONTOSO-ISSUING-CA";
    private const string Fabrikam = "FABRIKAM-ISSUING-CA";

    private static readonly TimeSpan s_patience = TimeSpan.FromSeconds(30);

    private static readonly string s_contoso = AcmeServerHarness.ConfigurationStringOf(Contoso);
    private static readonly string s_fabrikam = AcmeServerHarness.ConfigurationStringOf(Fabrikam);

    [Fact]
    public async Task A_Challenge_answered_while_a_probe_blocks_is_attempted_by_the_background_cycle_at_once()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(Contoso, new CertificateTemplateSpec("AcmeWebServer"));
        TaskCompletionSource probeStarted = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        harness.CertificationAuthorityClient.WhileProbing = _ =>
        {
            probeStarted.TrySetResult();

            return release.Task;
        };
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(cancellation);
        AcmeChallenge challenge = await client.StartHttpChallengeAsync(DnsName, cancellation);
        client.PublishHttpResponse(harness, DnsName, challenge);

        Task discovery = harness.RunDiscoveryCycleAsync(cancellation);
        await probeStarted.Task.WaitAsync(s_patience, cancellation);
        BackgroundCycleReport background = await harness.RunBackgroundCycleAsync(cancellation).WaitAsync(s_patience, cancellation);
        AcmeResponse authorization = await client.PostAsync(challenge.AuthorizationUrl!, "", cancellation);

        Assert.False(discovery.IsCompleted);
        Assert.True(background.Succeeded);
        Assert.Contains("\"status\":\"valid\"", authorization.Body);

        release.SetResult();
        await discovery.WaitAsync(s_patience, cancellation);
    }

    [Fact]
    public async Task A_second_Certification_Authority_is_probed_while_the_first_blocks()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority(Contoso, new CertificateTemplateSpec("AcmeWebServer"))
            .WithCertificationAuthority(Fabrikam, new CertificateTemplateSpec("AcmeWebServer"));
        TaskCompletionSource fabrikamProbed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        harness.CertificationAuthorityClient.WhileProbing = configurationString =>
        {
            if (configurationString == s_fabrikam)
            {
                fabrikamProbed.TrySetResult();

                return Task.CompletedTask;
            }

            return release.Task;
        };
        _ = harness.CreateClient();

        Task<BackgroundCycleReport> discovery = harness.RunDiscoveryCycleAsync(cancellation);
        await fabrikamProbed.Task.WaitAsync(s_patience, cancellation);

        Assert.False(discovery.IsCompleted);
        Assert.Contains(s_contoso, harness.CertificationAuthorityClient.Probes);

        release.SetResult();
        BackgroundCycleReport report = await discovery.WaitAsync(s_patience, cancellation);
        CertificationAuthorityReachabilityMonitor monitor = harness.Services.GetRequiredService<CertificationAuthorityReachabilityMonitor>();

        Assert.True(report.Succeeded);
        Assert.Equal(2, monitor.Current.Count);
        Assert.All(monitor.Current, outcome => Assert.True(outcome.IsReachable));
    }
}
