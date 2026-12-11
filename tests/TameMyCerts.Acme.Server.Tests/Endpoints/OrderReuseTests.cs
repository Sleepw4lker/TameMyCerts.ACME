using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// A newOrder for the very same request as an Order the Account has not finished is answered with
/// that Order, as Boulder answers it (ADR 0077): same Account, same Identifier set, same Profile
/// and same <c>replaces</c>, still pending or ready and not expired.
/// </summary>
public sealed class OrderReuseTests
{
    private const string DnsName = "www.example.test";
    private const string OtherDnsName = "api.example.test";

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"),
            new CertificateTemplateSpec("AcmeWebServerRsa").ForRsa());

    private static Task<AcmeResponse> OrderAsync(
        AcmeTestClient client,
        string? profile = null,
        string? replaces = null,
        params string[] dnsNames) =>
        client.NewOrderAsync(
            AcmeTestClient.OrderPayload(profile, replaces, [.. (dnsNames.Length is 0 ? [DnsName] : dnsNames).Select(name => ("dns", name))]),
            TestContext.Current.CancellationToken);

    [Fact]
    public async Task A_pending_Order_is_returned_again_for_the_same_request_with_its_own_URL()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Logging:LogLevel:Default", "Information");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse first = await OrderAsync(client);

        AcmeResponse again = await OrderAsync(client);

        Assert.Equal(HttpStatusCode.Created, first.StatusCode);
        Assert.Equal(HttpStatusCode.Created, again.StatusCode);
        Assert.Equal(first.Location, again.Location);
        Assert.Equal(first.Body, again.Body);
        Assert.StartsWith("""{"status":"pending",""", again.Body);

        // The Diagnostic Log says the second newOrder created nothing.
        string orderId = again.Location![(again.Location!.LastIndexOf('/') + 1)..];
        Assert.Single(
            harness.Log.Entries,
            entry => entry.Message == $"Order {orderId} of Account {client.AccountId} was returned again for a newOrder asking for the same.");
    }

    [Fact]
    public async Task A_ready_Order_is_returned_again_for_the_same_request()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse ready = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));

        AcmeResponse again = await OrderAsync(client);

        Assert.Equal(ready.Location, again.Location);
        Assert.Equal(HttpStatusCode.Created, again.StatusCode);
        Assert.StartsWith("""{"status":"ready",""", again.Body);
    }

    [Fact]
    public async Task The_order_names_are_listed_in_and_their_case_and_repetition_do_not_make_another_request()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse first = await OrderAsync(client, null, null, DnsName, OtherDnsName);

        AcmeResponse again = await OrderAsync(client, null, null, "API.example.test", DnsName, OtherDnsName);

        Assert.Equal(first.Location, again.Location);
    }

    [Fact]
    public async Task Another_Account_is_not_handed_the_Order()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient alice = new(harness);
        using AcmeTestClient bob = new(harness);
        await alice.RegisterAsync(TestContext.Current.CancellationToken);
        await bob.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse alices = await OrderAsync(alice);

        AcmeResponse bobs = await OrderAsync(bob);

        Assert.Equal(HttpStatusCode.Created, bobs.StatusCode);
        Assert.NotEqual(alices.Location, bobs.Location);
    }

    [Fact]
    public async Task Another_Identifier_set_is_another_request_whether_it_is_larger_or_smaller()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse both = await OrderAsync(client, null, null, DnsName, OtherDnsName);

        AcmeResponse smaller = await OrderAsync(client);
        AcmeResponse larger = await OrderAsync(client, null, null, DnsName, OtherDnsName, "ftp.example.test");

        Assert.NotEqual(both.Location, smaller.Location);
        Assert.NotEqual(both.Location, larger.Location);
        Assert.NotEqual(smaller.Location, larger.Location);
    }

    [Fact]
    public async Task Another_Profile_is_another_request_and_the_same_Profile_is_the_same_one()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse none = await OrderAsync(client);

        AcmeResponse named = await OrderAsync(client, "AcmeWebServer");
        AcmeResponse other = await OrderAsync(client, "AcmeWebServerRsa");
        AcmeResponse namedAgain = await OrderAsync(client, "acmewebserver");

        Assert.NotEqual(none.Location, named.Location);
        Assert.NotEqual(named.Location, other.Location);
        Assert.Equal(named.Location, namedAgain.Location);
    }

    [Fact]
    public async Task An_Order_naming_a_Predecessor_Certificate_is_returned_again_and_is_not_another_claim()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 predecessor = await client.ObtainCertificateAsync(harness, key, TestContext.Current.CancellationToken, DnsName);
        string certificateId = AcmeTestClient.CertificateIdOf(predecessor);
        AcmeResponse plain = await OrderAsync(client);
        AcmeResponse replacing = await OrderAsync(client, null, certificateId);

        AcmeResponse again = await OrderAsync(client, null, certificateId);

        Assert.NotEqual(plain.Location, replacing.Location);
        Assert.Equal(HttpStatusCode.Created, again.StatusCode);
        Assert.Equal(replacing.Location, again.Location);
    }

    [Fact]
    public async Task An_Order_that_named_no_Profile_is_still_one_after_a_finalize_that_reached_no_Certification_Authority()
    {
        // The template that finalize chose is taken back with the submission, so the Order is the
        // same request as before: one naming no Profile is handed it, one naming that template is not.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse ready = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        harness.CertificationAuthorityClient.SubmitFailure = new CertificationAuthorityUnreachableException("The RPC server is unavailable. 0x800706BA");
        AcmeResponse unavailable = await client.FinalizeAsync(ready, CertificateSigningRequests.WithoutSubject(key, DnsName), TestContext.Current.CancellationToken);

        AcmeResponse again = await OrderAsync(client);
        AcmeResponse named = await OrderAsync(client, "AcmeWebServer");

        Assert.Equal(HttpStatusCode.ServiceUnavailable, unavailable.StatusCode);
        Assert.Equal(ready.Location, again.Location);
        Assert.StartsWith("""{"status":"ready",""", again.Body);
        Assert.NotEqual(ready.Location, named.Location);
    }

    [Fact]
    public async Task An_expired_Order_is_not_returned()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse first = await OrderAsync(client);

        harness.Clock.Advance(Order.Lifetime + TimeSpan.FromSeconds(1));
        AcmeResponse again = await OrderAsync(client);

        Assert.Equal(HttpStatusCode.Created, again.StatusCode);
        Assert.NotEqual(first.Location, again.Location);
    }

    [Fact]
    public async Task A_valid_Order_is_not_returned_and_the_next_request_gets_an_Order_of_its_own()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        using ECDsa key = CertificateSigningRequests.NewKey();
        AcmeResponse ready = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        AcmeResponse finalized = await client.FinalizeAsync(ready, CertificateSigningRequests.WithoutSubject(key, DnsName), TestContext.Current.CancellationToken);

        AcmeResponse next = await OrderAsync(client);

        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        Assert.Equal(HttpStatusCode.Created, next.StatusCode);
        Assert.NotEqual(ready.Location, next.Location);
        Assert.DoesNotContain("\"certificate\"", next.Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_reused_Order_takes_no_newOrder_permit_and_a_different_request_still_does()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:NewOrder:PermitLimit", "1");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse first = await OrderAsync(client);

        AcmeResponse again = await OrderAsync(client);
        AcmeResponse different = await OrderAsync(client, null, null, OtherDnsName);

        Assert.Equal(first.Location, again.Location);
        Assert.Equal(HttpStatusCode.TooManyRequests, different.StatusCode);
    }
}
