using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// An appliance addressed by IP obtains a certificate for that IP (RFC 8738), proving control
/// over HTTP on port 80 the same way a name does.
/// </summary>
public sealed class IpIdentifierTests
{
    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    [Theory]
    [InlineData("192.0.2.10", "http://192.0.2.10/.well-known/acme-challenge/")]
    [InlineData("2001:db8::1", "http://[2001:db8::1]/.well-known/acme-challenge/")]
    public async Task An_IP_Identifier_is_validated_over_HTTP_at_the_address(string address, string wellKnownPrefix)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.NewOrderAsync(
            $$"""{"identifiers":[{"type":"ip","value":"{{address}}"}]}""",
            TestContext.Current.CancellationToken);
        string authorizationUrl = RawJson.Strings(order.Body, "authorizations").Single();
        AcmeResponse authorization = await client.PostAsync(authorizationUrl, "", TestContext.Current.CancellationToken);
        AcmeChallenge challenge = AcmeTestClient.ChallengeOf(authorization.Body, "http-01");
        harness.OutboundHttpProbe.Responses[new Uri(wellKnownPrefix + challenge.Token)] =
            new OutboundHttpResponse(200, client.KeyAuthorizationFor(challenge.Token));

        await client.PostAsync(challenge.Url, "{}", TestContext.Current.CancellationToken);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse ready = await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken);

        Assert.Contains($$"""{"type":"ip","value":"{{address}}"}""", authorization.Body);
        Assert.Equal(wellKnownPrefix + challenge.Token, Assert.Single(harness.OutboundHttpProbe.Requests).AbsoluteUri);
        Assert.StartsWith("""{"status":"ready",""", ready.Body);
    }
}
