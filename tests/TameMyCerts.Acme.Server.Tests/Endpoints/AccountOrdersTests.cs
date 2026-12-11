using System.Net;
using System.Text;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Protocol;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// The Account's orders list (RFC 8555 §7.1.2.1): what an Account has been issued, or is being
/// issued, without opening the database.
/// </summary>
public sealed class AccountOrdersTests
{
    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    private static string OrderFor(string dnsName) => $$"""{"identifiers":[{"type":"dns","value":"{{dnsName}}"}]}""";

    [Fact]
    public async Task Lists_the_Accounts_Orders_oldest_first()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse first = await client.NewOrderAsync(OrderFor("one.example.test"), TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromMinutes(1));
        AcmeResponse second = await client.NewOrderAsync(OrderFor("two.example.test"), TestContext.Current.CancellationToken);

        AcmeResponse listed = await client.PostAsync(client.AccountUrl + "/orders", "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, listed.StatusCode);
        Assert.Equal("application/json", listed.ContentType);
        Assert.Equal($$"""{"orders":["{{first.Location}}","{{second.Location}}"]}""", listed.Body);
    }

    [Fact]
    public async Task A_list_longer_than_a_page_is_paged_with_a_next_link_and_every_Order_comes_once()
    {
        // RFC 8555 §7.1.2.1: the next page is the URL of the Link header with rel="next", POSTed
        // as-GET like the first (the signed url includes the cursor). The Order a page boundary
        // falls on is on one page only.
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:NewOrder:PermitLimit", "1000");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        List<string> placed = [];

        for (int index = 0; index < AcmeOrdersDocument.PageSize + 5; index++)
        {
            harness.Clock.Advance(TimeSpan.FromSeconds(10));
            AcmeResponse order = await client.NewOrderAsync(OrderFor($"host{index}.example.test"), TestContext.Current.CancellationToken);
            Assert.Equal(HttpStatusCode.Created, order.StatusCode);
            placed.Add(order.Location!);
        }

        AcmeResponse first = await client.PostAsync(client.AccountUrl + "/orders", "", TestContext.Current.CancellationToken);
        string next = NextLinkOf(first)!;
        AcmeResponse second = await client.PostAsync(next, "", TestContext.Current.CancellationToken);

        IReadOnlyList<string> firstPage = RawJson.Strings(first.Body, "orders");
        IReadOnlyList<string> secondPage = RawJson.Strings(second.Body, "orders");
        Assert.Equal(AcmeOrdersDocument.PageSize, firstPage.Count);
        Assert.Equal(5, secondPage.Count);
        Assert.Equal(placed, [.. firstPage, .. secondPage]);
        Assert.Null(NextLinkOf(second));
        Assert.True(Encoding.UTF8.GetByteCount(new Uri(next).Query) < 256);
        Assert.Equal(AcmeTestClient.IndexLink, Assert.Single(second.Links));
    }

    [Fact]
    public async Task A_list_that_fits_one_page_has_no_next_link()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await client.NewOrderAsync(OrderFor("one.example.test"), TestContext.Current.CancellationToken);

        AcmeResponse listed = await client.PostAsync(client.AccountUrl + "/orders", "", TestContext.Current.CancellationToken);

        Assert.Null(NextLinkOf(listed));
    }

    [Theory]
    [InlineData("not-a-cursor!")]
    [InlineData("")]
    [InlineData("bm8tZG90")]
    public async Task A_cursor_the_ACME_Server_did_not_issue_is_refused_as_malformed(string cursor)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse refused = await client.PostAsync(
            client.AccountUrl + "/orders?cursor=" + cursor,
            "",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:malformed","detail":"The cursor is not one this ACME Server issued.","status":400}""",
            refused.Body);
    }

    [Fact]
    public async Task A_request_whose_signed_url_leaves_out_the_cursor_is_refused()
    {
        // The JWS url is the request URL (RFC 8555 §6.4.1), query string included.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        string cursor = OrdersCursor.Encode(new OrdersPosition(harness.Clock.GetUtcNow().UtcDateTime, "x"));

        AcmeResponse refused = await client.PostAsync(
            client.AccountUrl + "/orders?cursor=" + cursor,
            "",
            TestContext.Current.CancellationToken,
            request => request.Url = client.AccountUrl + "/orders");

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Contains("does not match the request URL", refused.Body);
    }

    private static string? NextLinkOf(AcmeResponse response)
    {
        string? link = response.Links.SingleOrDefault(value => value.EndsWith(";rel=\"next\"", StringComparison.Ordinal));

        return link is null ? null : link[1..link.IndexOf('>', StringComparison.Ordinal)];
    }

    [Fact]
    public async Task A_plain_GET_on_the_orders_list_is_refused_with_405_malformed()
    {
        // The list hangs off the account URL, which every proxy and access log in front holds as
        // the kid of every signed request; by GET it would hand out every Order, and through the
        // tolerated GET on an order resource its Identifiers and certificate (ADR 0037).
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await client.NewOrderAsync(OrderFor("one.example.test"), TestContext.Current.CancellationToken);

        HttpResponseMessage response = await client.Http.GetAsync(client.AccountUrl + "/orders", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.MethodNotAllowed, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal("POST", Assert.Single(response.Content.Headers.Allow));
        Assert.Equal(
            AccountResourceTests.PlainGetRefused,
            await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task An_Account_with_no_Orders_lists_an_empty_array()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse listed = await client.PostAsync(client.AccountUrl + "/orders", "", TestContext.Current.CancellationToken);

        Assert.Equal("""{"orders":[]}""", listed.Body);
    }

    [Fact]
    public async Task Invalid_Orders_are_left_out()
    {
        // RFC 8555 §7.1.2.1: pending Orders are listed, invalid ones are not. Invalid here is what
        // a client would read on the Order: an Authorization given up, or the week run out.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse givenUp = await client.NewOrderAsync(OrderFor("given-up.example.test"), TestContext.Current.CancellationToken);
        await client.PostAsync(
            RawJson.Strings(givenUp.Body, "authorizations").Single(),
            """{"status":"deactivated"}""",
            TestContext.Current.CancellationToken);
        AcmeResponse expired = await client.NewOrderAsync(OrderFor("expired.example.test"), TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromDays(7));
        AcmeResponse current = await client.NewOrderAsync(OrderFor("current.example.test"), TestContext.Current.CancellationToken);

        AcmeResponse listed = await client.PostAsync(client.AccountUrl + "/orders", "", TestContext.Current.CancellationToken);

        Assert.Equal($$"""{"orders":["{{current.Location}}"]}""", listed.Body);
        Assert.DoesNotContain(givenUp.Location!, listed.Body);
        Assert.DoesNotContain(expired.Location!, listed.Body);
    }

    [Fact]
    public async Task Another_Account_cannot_read_the_list()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient alice = new(harness);
        using AcmeTestClient bob = new(harness);
        await alice.RegisterAsync(TestContext.Current.CancellationToken);
        await bob.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse refused = await bob.PostAsync(alice.AccountUrl + "/orders", "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:unauthorized","detail":"The Account in 'kid' is not the Account at this URL.","status":403}""",
            refused.Body);
    }

    [Fact]
    public async Task The_list_takes_a_request_by_kid_like_any_other_Account_resource()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse refused = await client.PostAsync(
            client.AccountUrl + "/orders",
            "",
            TestContext.Current.CancellationToken,
            request =>
            {
                request.Kid = null;
                request.JwkJson = client.Key.Jwk;
            });

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:malformed","detail":"This resource takes the Account's URL in 'kid'; 'jwk' is for registering a key.","status":400}""",
            refused.Body);
    }

    [Fact]
    public async Task A_plain_GET_on_the_orders_list_of_an_Account_that_does_not_exist_gets_the_same_405()
    {
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();

        HttpResponseMessage response = await client.GetAsync(
            "/acme/account/AAAAAAAAAAAAAAAAAAAAAA/orders",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.MethodNotAllowed, response.StatusCode);
        Assert.Equal(
            AccountResourceTests.PlainGetRefused,
            await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }
}
