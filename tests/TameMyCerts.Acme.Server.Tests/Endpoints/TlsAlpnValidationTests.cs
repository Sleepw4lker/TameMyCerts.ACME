using System.Net;
using System.Security.Authentication;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// A client proves control of a name, or an address, by presenting a Validation Certificate in a
/// TLS handshake on port 443 (RFC 8737, RFC 8738 §6), and the Order reaches ready. Validation runs
/// in the background cycle, from the database, and the tests drive the cycle explicitly.
/// </summary>
public sealed class TlsAlpnValidationTests
{
    private const string DnsName = "www.example.test";

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    [Fact]
    public async Task A_client_proves_control_over_TLS_and_the_Order_reaches_ready()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge challenge = await client.StartTlsAlpnChallengeAsync(DnsName, TestContext.Current.CancellationToken);
        client.PublishValidationCertificate(harness, DnsName, challenge);

        BackgroundCycleReport cycle = await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse validated = await client.PostAsync(challenge.Url, "", TestContext.Current.CancellationToken);
        AcmeResponse authorization = await client.PostAsync(challenge.AuthorizationUrl!, "", TestContext.Current.CancellationToken);
        AcmeResponse ready = await client.PostAsync(challenge.OrderUrl!, "", TestContext.Current.CancellationToken);

        Assert.True(cycle.Succeeded);
        TlsAlpnTarget target = Assert.Single(harness.TlsAlpnProbe.Requests);
        Assert.Equal(DnsName, target.Host);
        Assert.Equal(443, target.Port);
        Assert.Equal(DnsName, target.ServerName);
        Assert.Empty(harness.OutboundHttpProbe.Requests);
        Assert.Equal(
            $$"""{"type":"tls-alpn-01","url":"{{challenge.Url}}","status":"valid","token":"{{challenge.Token}}","validated":"2026-03-01T12:00:00Z"}""",
            validated.Body);
        Assert.StartsWith("""{"identifier":{"type":"dns","value":"www.example.test"},"status":"valid",""", authorization.Body);
        Assert.StartsWith("""{"status":"ready",""", ready.Body);
    }

    [Theory]
    [InlineData("192.0.2.10", "10.2.0.192.in-addr.arpa")]
    [InlineData("2001:db8::1", "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa")]
    public async Task An_IP_Identifier_is_validated_over_TLS_at_the_address_with_its_reverse_mapping_as_server_name(string address, string serverName)
    {
        // RFC 8738 §6: an address literal cannot go in the SNI, so its reverse-mapping name does,
        // and the Validation Certificate names the address itself.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.NewOrderAsync(
            $$"""{"identifiers":[{"type":"ip","value":"{{address}}"}]}""",
            TestContext.Current.CancellationToken);
        string authorizationUrl = RawJson.Strings(order.Body, "authorizations").Single();
        AcmeResponse authorization = await client.PostAsync(authorizationUrl, "", TestContext.Current.CancellationToken);
        AcmeChallenge challenge = AcmeTestClient.ChallengeOf(authorization.Body, "tls-alpn-01");
        client.PublishValidationCertificate(harness, address, challenge);

        await client.PostAsync(challenge.Url, "{}", TestContext.Current.CancellationToken);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse ready = await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken);

        TlsAlpnTarget target = Assert.Single(harness.TlsAlpnProbe.Requests);
        Assert.Equal(address, target.Host);
        Assert.Equal(443, target.Port);
        Assert.Equal(serverName, target.ServerName);
        Assert.StartsWith("""{"status":"ready",""", ready.Body);
    }

    [Fact]
    public async Task A_host_that_answers_on_443_without_acme_tls_1_fails_the_Challenge_as_a_TLS_problem()
    {
        // The web server's ordinary HTTPS listener answered: the host was reached, so the
        // server owner is pointed at the TLS listener, not the firewall. One attempt, so that the
        // Authorization fails within the test rather than on a retry schedule.
        using AcmeServerHarness harness = Harness().WithList("Acme:Validation:RetryDelays");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge challenge = await client.StartTlsAlpnChallengeAsync(DnsName, TestContext.Current.CancellationToken);
        harness.TlsAlpnProbe.Handshakes[DnsName] = new TlsAlpnHandshake("http/1.1", SslProtocols.Tls13, null);

        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse failed = await client.PostAsync(challenge.Url, "", TestContext.Current.CancellationToken);
        AcmeResponse authorization = await client.PostAsync(challenge.AuthorizationUrl!, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, failed.StatusCode);
        Assert.Contains("\"status\":\"invalid\"", failed.Body);
        Assert.Contains(
            "\"error\":{\"type\":\"urn:ietf:params:acme:error:tls\",\"detail\":\"www.example.test:443 did not negotiate the acme-tls/1 protocol.",
            failed.Body);
        Assert.StartsWith("""{"identifier":{"type":"dns","value":"www.example.test"},"status":"invalid",""", authorization.Body);
    }

    [Fact]
    public async Task A_host_with_nothing_listening_on_443_fails_the_Challenge_as_a_connection_problem()
    {
        using AcmeServerHarness harness = Harness().WithList("Acme:Validation:RetryDelays");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge challenge = await client.StartTlsAlpnChallengeAsync(DnsName, TestContext.Current.CancellationToken);

        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse failed = await client.PostAsync(challenge.Url, "", TestContext.Current.CancellationToken);

        Assert.Contains("\"error\":{\"type\":\"urn:ietf:params:acme:error:connection\",\"detail\":\"Connecting to www.example.test:443 failed:", failed.Body);
    }
}
