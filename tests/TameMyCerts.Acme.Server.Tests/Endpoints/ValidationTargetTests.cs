using System.Net;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// Which hosts the running ACME Server will connect to in order to perform a Challenge: the
/// addresses it refuses outright, the private ones it serves because that is its purpose, and what
/// a client is told in each case (ADR 0044).
/// </summary>
public sealed class ValidationTargetTests
{
    private const string DnsName = "www.example.test";

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    [Fact]
    public async Task An_Order_for_a_private_address_is_placed_because_that_is_what_this_ACME_Server_is_for()
    {
        // There is no setting that refuses these. An internal AD CS PKI issuing for 10.0.0.0/8 is
        // the ordinary deployment, so it works with no configuration at all (ADR 0044).
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse order = await client.NewOrderAsync(
            """{"identifiers":[{"type":"ip","value":"10.1.2.3"}]}""",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, order.StatusCode);
    }

    [Fact]
    public async Task An_Order_for_an_address_the_deployment_excluded_is_refused_when_it_is_placed()
    {
        // ADR 0045: the answer is known when the Order is placed, so the client is told at once
        // rather than left to watch a Challenge fail. The detail names no list: which one matched
        // is the deployment's configuration, and the Diagnostic Log states it exactly.
        using AcmeServerHarness harness = Harness()
            .WithList("Acme:Validation:DeniedConnectionTargets", "10.1.0.0/16");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse order = await client.NewOrderAsync(
            """{"identifiers":[{"type":"ip","value":"10.1.2.3"}]}""",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, order.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:rejectedIdentifier","detail":"'10.1.2.3' is an excluded address, which this ACME Server does not validate against.","status":400}""",
            order.Body);
    }

    [Fact]
    public async Task A_name_that_resolves_to_loopback_is_never_fetched()
    {
        // The exposure #46 described: the Readiness Endpoint answers callers on this host, so a
        // Challenge must not be able to make the ACME Server fetch its own loopback.
        using AcmeServerHarness harness = Harness().WithList("Acme:Validation:RetryDelays");
        harness.AddressResolver.Addresses[DnsName] = [IPAddress.Loopback];
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge challenge = await client.StartHttpChallengeAsync(DnsName, TestContext.Current.CancellationToken);

        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse attempted = await client.PostAsync(challenge.Url, "", TestContext.Current.CancellationToken);

        Assert.Empty(harness.OutboundHttpProbe.Requests);
        Assert.Contains("urn:ietf:params:acme:error:connection", attempted.Body);
        Assert.Contains(
            "www.example.test resolves to 127.0.0.1, which is a loopback address",
            attempted.Body);
    }

    [Fact]
    public async Task A_redirect_to_a_host_on_loopback_is_not_followed_and_is_not_described_to_the_client()
    {
        // ADR 0044: a redirect target is whoever answered's choice, so the client learns that the
        // hop was refused and nothing about where it led.
        using AcmeServerHarness harness = Harness().WithList("Acme:Validation:RetryDelays");
        harness.AddressResolver.Addresses["internal.example.test"] = [IPAddress.Loopback];
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge challenge = await client.StartHttpChallengeAsync(DnsName, TestContext.Current.CancellationToken);
        Uri wellKnown = new($"http://{DnsName}/.well-known/acme-challenge/{challenge.Token}");
        harness.OutboundHttpProbe.Responses[wellKnown] = new OutboundHttpResponse(
            302,
            string.Empty,
            "http://internal.example.test/health/ready");

        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse attempted = await client.PostAsync(challenge.Url, "", TestContext.Current.CancellationToken);

        Assert.Equal(wellKnown, Assert.Single(harness.OutboundHttpProbe.Requests));
        Assert.Contains(
            $"Fetching {wellKnown} followed a redirect to a host this ACME Server does not validate against.",
            attempted.Body);
        Assert.DoesNotContain("internal.example.test", attempted.Body);
        Assert.DoesNotContain("health/ready", attempted.Body);
    }
}
