using System.Net;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// Account deactivation (RFC 8555 §7.3.6): a client walks away cleanly, and nothing its key
/// signs is honoured again.
/// </summary>
public sealed class AccountDeactivationTests
{
    private const string DeactivatePayload = """{"status":"deactivated"}""";

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    [Fact]
    public async Task Deactivates_the_Account_and_nothing_signed_by_it_is_honoured_afterwards()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken, """{"contact":["mailto:admin@example.test"]}""");

        AcmeResponse deactivated = await client.PostAsync(client.AccountUrl!, DeactivatePayload, TestContext.Current.CancellationToken);
        AcmeResponse afterwards = await client.PostAsync(client.AccountUrl!, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, deactivated.StatusCode);
        Assert.Equal(
            $$"""{"status":"deactivated","orders":"{{client.AccountUrl}}/orders"}""",
            deactivated.Body);
        Assert.Equal(HttpStatusCode.Forbidden, afterwards.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:unauthorized","detail":"The Account is deactivated.","status":403}""",
            afterwards.Body);
    }

    [Fact]
    public async Task A_status_of_valid_asks_for_nothing_because_certbot_posts_the_account_object_back_when_it_updates()
    {
        // certbot updates an Account by posting the account object it was handed back, with the
        // status this ACME Server put there left in. Refusing that status would make every such
        // update from certbot a malformed request. Boulder answers the same.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken, """{"contact":["mailto:admin@example.test"]}""");

        AcmeResponse updated = await client.PostAsync(
            client.AccountUrl!,
            """{"status":"valid","contact":["mailto:ops@example.test"]}""",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, updated.StatusCode);
        Assert.Equal(
            $$"""{"status":"valid","orders":"{{client.AccountUrl}}/orders"}""",
            updated.Body);
    }

    [Theory]
    [InlineData("\"revoked\"")]
    [InlineData("\"pending\"")]
    [InlineData("\"\"")]
    [InlineData("\"Deactivated\"")]
    [InlineData("1")]
    [InlineData("true")]
    [InlineData("null")]
    [InlineData("""{"deactivated":true}""")]
    [InlineData("""["deactivated"]""")]
    public async Task Ignores_any_other_status_because_RFC_8555_7_3_2_says_to__and_still_ignores_the_contact_sent_with_it(string status)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken, """{"contact":["mailto:admin@example.test"]}""");

        AcmeResponse updated = await client.PostAsync(
            client.AccountUrl!,
            $$"""{"status":{{status}},"contact":["mailto:ops@example.test"]}""",
            TestContext.Current.CancellationToken);
        AcmeResponse afterwards = await client.PostAsync(client.AccountUrl!, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, updated.StatusCode);
        Assert.Equal(
            $$"""{"status":"valid","orders":"{{client.AccountUrl}}/orders"}""",
            updated.Body);
        Assert.Equal(updated.Body, afterwards.Body);
    }

    [Theory]
    [InlineData("\"\\uD800\"")]
    [InlineData("\"\\uDC00deactivated\"")]
    [InlineData("\"deactivated\\uD800\"")]
    public async Task A_status_string_holding_an_unpaired_surrogate_escape_is_ignored_like_any_other_status_not_a_server_error(string status)
    {
        // The JSON parser does not check a string's escaped surrogates; reading the string does,
        // and throws. A status the ACME Server cannot read is not 'deactivated', so it is ignored
        // like every other status (RFC 8555 §7.3.2), and the Account stays as it was.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse updated = await client.PostAsync(
            client.AccountUrl!,
            $$"""{"status":{{status}}}""",
            TestContext.Current.CancellationToken);
        AcmeResponse afterwards = await client.PostAsync(client.AccountUrl!, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, updated.StatusCode);
        Assert.Equal(
            $$"""{"status":"valid","orders":"{{client.AccountUrl}}/orders"}""",
            updated.Body);
        Assert.Equal(updated.Body, afterwards.Body);
    }

    [Fact]
    public async Task Deactivation_cancels_the_pending_Orders_and_Authorizations_and_nothing_queued_is_attempted()
    {
        // RFC 8555 §7.3.6 asks the server to cancel what the Account had in flight. Here that is
        // the pending Authorization, which takes its Order and its queued Challenge with it: the
        // server owner who walked away is not probed on their behalf. Read by plain GET, since
        // the key is refused from here on.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge queued = await client.StartHttpChallengeAsync("www.example.test", TestContext.Current.CancellationToken);
        client.PublishHttpResponse(harness, "www.example.test", queued);

        AcmeResponse deactivated = await client.PostAsync(client.AccountUrl!, DeactivatePayload, TestContext.Current.CancellationToken);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        string order = await client.Http.GetStringAsync(queued.OrderUrl, TestContext.Current.CancellationToken);
        string authorization = await client.Http.GetStringAsync(queued.AuthorizationUrl, TestContext.Current.CancellationToken);
        string challenge = await client.Http.GetStringAsync(queued.Url, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, deactivated.StatusCode);
        Assert.Empty(harness.OutboundHttpProbe.Requests);
        Assert.StartsWith("""{"status":"invalid",""", order);
        Assert.Contains("\"status\":\"deactivated\",\"expires\"", authorization);
        Assert.Contains(
            """
            "error":{"type":"urn:ietf:params:acme:error:unauthorized","detail":"The Authorization was deactivated before this Challenge was attempted."}
            """,
            challenge);
    }

    [Fact]
    public async Task A_valid_Authorization_and_a_finished_Order_are_left_as_they_are()
    {
        // Nothing can be done with them once the key is refused, and the Order is what an
        // administrator reads to see what was issued.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge proven = await client.ProveControlOverHttpAsync(harness, "www.example.test", TestContext.Current.CancellationToken);

        await client.PostAsync(client.AccountUrl!, DeactivatePayload, TestContext.Current.CancellationToken);
        string order = await client.Http.GetStringAsync(proven.OrderUrl, TestContext.Current.CancellationToken);
        string authorization = await client.Http.GetStringAsync(proven.AuthorizationUrl, TestContext.Current.CancellationToken);

        Assert.StartsWith("""{"status":"ready",""", order);
        Assert.Contains("\"status\":\"valid\",\"expires\"", authorization);
    }

    [Fact]
    public async Task A_deactivated_key_cannot_register_again_and_is_told_why()
    {
        // Registration with a known key returns the Account it has; for a deactivated one that
        // would hand the client a URL it can do nothing with, so it is told the Account is gone
        // instead — Boulder's answer, which is what clients have been written against.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await client.PostAsync(client.AccountUrl!, DeactivatePayload, TestContext.Current.CancellationToken);

        client.AccountUrl = null;
        AcmeResponse refused = await client.RegisterAsync(TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Null(refused.Location);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:unauthorized","detail":"An Account exists for this key but is deactivated. Register with another key.","status":403}""",
            refused.Body);
    }
}
