using System.Buffers.Text;
using System.Data.Common;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Server.RateLimiting;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// Every limit the ACME Server applies, each asked inside its handler because the Account it is
/// counted against, or the outcome it counts, is known only there (ADR 0025, ADR 0049): newAccount
/// counts Accounts created per client address, and the nonce limit is among them, since a badNonce
/// refusal spends from it too (ADR 0065). All per ACME Server node, all under one off switch.
/// </summary>
public sealed class RateLimitingTests
{
    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    private static async Task<AcmeResponse> RegisterWithFreshKeyAsync(AcmeServerHarness harness)
    {
        using AcmeTestClient client = new(harness);

        return await client.RegisterAsync(TestContext.Current.CancellationToken);
    }

    private static Task<AcmeResponse> OrderAsync(AcmeTestClient client, string dnsName) =>
        client.NewOrderAsync(
            $$"""{"identifiers":[{"type":"dns","value":"{{dnsName}}"}]}""",
            TestContext.Current.CancellationToken);

    /// <summary>
    /// A POST whose body is not a JWS at all: the cheapest thing that fails verification, and so
    /// what the verification failure limit is there for.
    /// </summary>
    private static async Task<AcmeResponse> PostGarbageAsync(AcmeServerHarness harness)
    {
        using HttpClient http = harness.CreateClient();
        using StringContent body = new("{\"not\":\"a jws\"}", Encoding.UTF8, "application/jose+json");
        HttpResponseMessage response = await http.PostAsync(
            "/acme/new-order",
            body,
            TestContext.Current.CancellationToken);

        return new AcmeResponse(
            response,
            await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    /// <summary>
    /// A newAccount request signed with the nonce given rather than one fetched for it, so that
    /// newNonce is not asked and the only permit spent from the nonce window is the one this
    /// request's outcome spends.
    /// </summary>
    private static async Task<AcmeResponse> PostSignedWithAsync(AcmeTestClient client, string? nonce)
    {
        JwsRequestBuilder builder = new(client.Key)
        {
            Url = AcmeTestClient.NewAccountUrl,
            Payload = "{}",
            Nonce = nonce,
            JwkJson = client.Key.Jwk,
        };
        HttpResponseMessage response = await client.Http.PostAsync(
            AcmeTestClient.NewAccountUrl,
            builder.Build(),
            TestContext.Current.CancellationToken);

        return new AcmeResponse(
            response,
            await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    /// <summary>
    /// Asks for the revocation of a certificate the same Certification Authority issued beside
    /// ACME, signed with its own key: no Account anywhere, a JWS that verifies, and the refusal
    /// this ACME Server writes an Audit Event for (ADR 0004).
    /// </summary>
    private static async Task<AcmeResponse> RevokeAStrangersCertificateAsync(AcmeServerHarness harness)
    {
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = harness.CertificationAuthorityClient.IssueBesideAcme(
            CertificateSigningRequests.WithoutSubject(key, "intranet.example.test"));
        using AcmeTestClient holder = new(harness, AcmeSigningKey.FromEcdsa(key));

        return await holder.PostAsync(
            AcmeServerHarness.BaseUrl + "/acme/revoke-cert",
            $$"""{"certificate":"{{Base64Url.EncodeToString(certificate.RawData)}}"}""",
            TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task Account_creation_beyond_the_limit_is_refused_with_rateLimited_and_a_Retry_After()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:NewAccount:PermitLimit", "2");

        AcmeResponse first = await RegisterWithFreshKeyAsync(harness);
        AcmeResponse second = await RegisterWithFreshKeyAsync(harness);
        harness.Clock.Advance(TimeSpan.FromMinutes(20));
        AcmeResponse third = await RegisterWithFreshKeyAsync(harness);

        Assert.Equal(HttpStatusCode.Created, first.StatusCode);
        Assert.Equal(HttpStatusCode.Created, second.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, third.StatusCode);
        Assert.Equal("application/problem+json", third.ContentType);

        // What is left of the shipped window of three hours, twenty minutes into it.
        Assert.Equal("9600", third.Header("Retry-After"));
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:rateLimited","detail":"Too many requests from this address; retry after 9600 seconds. This limit applies per ACME Server node.","status":429}""",
            third.Body);

        // The request consumed its nonce, so the refusal carries the next one, as any error of a POST does.
        Assert.NotNull(third.ReplayNonce);
    }

    [Fact]
    public async Task Look_ups_of_an_existing_Account_and_onlyReturnExisting_misses_spend_nothing_from_the_newAccount_limit()
    {
        // The limit counts Accounts created per address: a client that finds its Account through
        // newAccount (RFC 8555 §7.3.1) on every run is answered every time, however often.
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:NewAccount:PermitLimit", "2");
        using AcmeTestClient registered = new(harness);
        Assert.Equal(HttpStatusCode.Created, (await registered.RegisterAsync(TestContext.Current.CancellationToken)).StatusCode);

        for (int attempt = 0; attempt < 3; attempt++)
        {
            // Without its Account URL, the client signs newAccount with its key embedded, as a
            // client that has forgotten its Account does.
            registered.AccountUrl = null;
            AcmeResponse lookUp = await registered.RegisterAsync(TestContext.Current.CancellationToken);
            registered.AccountUrl = null;
            AcmeResponse existingOnly = await registered.RegisterAsync(TestContext.Current.CancellationToken, """{"onlyReturnExisting":true}""");
            using AcmeTestClient stranger = new(harness);
            AcmeResponse miss = await stranger.RegisterAsync(TestContext.Current.CancellationToken, """{"onlyReturnExisting":true}""");
            AcmeResponse emptyPayload = await stranger.RegisterAsync(TestContext.Current.CancellationToken, "");

            Assert.Equal(HttpStatusCode.OK, lookUp.StatusCode);
            Assert.Equal(HttpStatusCode.OK, existingOnly.StatusCode);
            Assert.Equal(HttpStatusCode.BadRequest, miss.StatusCode);
            Assert.Contains("accountDoesNotExist", miss.Body, StringComparison.Ordinal);
            Assert.Equal(HttpStatusCode.BadRequest, emptyPayload.StatusCode);
            Assert.Contains("malformed", emptyPayload.Body, StringComparison.Ordinal);
        }

        AcmeResponse second = await RegisterWithFreshKeyAsync(harness);
        AcmeResponse third = await RegisterWithFreshKeyAsync(harness);

        Assert.Equal(HttpStatusCode.Created, second.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, third.StatusCode);
        Assert.Equal("10800", third.Header("Retry-After"));
        Assert.NotNull(third.ReplayNonce);
    }

    [Fact]
    public async Task An_existing_Account_is_still_returned_once_the_address_has_spent_its_newAccount_window()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:NewAccount:PermitLimit", "1");
        using AcmeTestClient registered = new(harness);
        await registered.RegisterAsync(TestContext.Current.CancellationToken);
        string? accountUrl = registered.AccountUrl;
        AcmeResponse refused = await RegisterWithFreshKeyAsync(harness);
        registered.AccountUrl = null;

        AcmeResponse lookUp = await registered.RegisterAsync(TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.Equal(HttpStatusCode.OK, lookUp.StatusCode);
        Assert.Equal(accountUrl, lookUp.Location);
    }

    [Fact]
    public void Accounts_and_Orders_are_limited_at_Lets_Encrypts_production_rates_by_default()
    {
        RateLimitingOptions options = new();

        Assert.True(options.Enabled);
        Assert.Equal(10, options.NewAccount.PermitLimit);
        Assert.Equal(TimeSpan.FromHours(3), options.NewAccount.Window);
        Assert.Equal(300, options.NewOrder.PermitLimit);
        Assert.Equal(TimeSpan.FromHours(3), options.NewOrder.Window);
    }

    [Fact]
    public async Task A_window_of_three_hours_reports_the_time_left_in_it_as_the_Retry_After()
    {
        // Only the permit count is lowered; the window is the shipped three hours.
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:NewAccount:PermitLimit", "1");

        await RegisterWithFreshKeyAsync(harness);
        AcmeResponse refused = await RegisterWithFreshKeyAsync(harness);

        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.Equal("10800", refused.Header("Retry-After"));
    }

    [Fact]
    public async Task A_refusal_by_the_newAccount_limit_is_logged_as_Information_naming_the_limit_and_the_subject()
    {
        using AcmeServerHarness harness = Harness()
            .WithSetting("Logging:LogLevel:Default", "Information")
            .WithSetting("Acme:RateLimiting:NewAccount:PermitLimit", "1");

        await RegisterWithFreshKeyAsync(harness);
        AcmeResponse refused = await RegisterWithFreshKeyAsync(harness);

        LogCaptureEntry entry = Assert.Single(
            harness.Log.Entries,
            e => e.Message.Contains("rate limit refused", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Information, entry.Level);
        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.Equal(
            "The NewAccount rate limit refused a request: this address has spent its window on this node.",
            entry.Message);
    }

    [Fact]
    public async Task Nonce_creation_beyond_the_limit_is_refused()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:Nonce:PermitLimit", "2");
        using HttpClient client = harness.CreateClient();

        HttpResponseMessage first = await client.SendAsync(new HttpRequestMessage(HttpMethod.Head, "/acme/new-nonce"), TestContext.Current.CancellationToken);
        HttpResponseMessage second = await client.GetAsync("/acme/new-nonce", TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromSeconds(17));
        HttpResponseMessage third = await client.SendAsync(new HttpRequestMessage(HttpMethod.Head, "/acme/new-nonce"), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, second.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, third.StatusCode);
        Assert.Equal("43", third.Headers.RetryAfter!.ToString());
        Assert.False(third.Headers.Contains("Replay-Nonce"));
    }

    [Fact]
    public async Task The_nonce_limit_does_not_touch_the_directory()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:Nonce:PermitLimit", "1");
        using HttpClient client = harness.CreateClient();
        await client.GetAsync("/acme/new-nonce", TestContext.Current.CancellationToken);

        HttpResponseMessage directory = await client.GetAsync(
            "/acme/directory",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, directory.StatusCode);
    }

    [Fact]
    public async Task A_badNonce_refusal_beyond_the_nonce_limit_is_refused_with_rateLimited_and_no_nonce()
    {
        // A stale nonce costs a caller one signature with a key of its own making, and each
        // refusal carries a fresh nonce: a row. Without this, that is the cheapest way to grow the
        // nonce table from outside (ADR 0065).
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:Nonce:PermitLimit", "1");
        using AcmeTestClient client = new(harness);

        AcmeResponse first = await PostSignedWithAsync(client, "AAAAAAAAAAAAAAAAAAAAAA");
        harness.Clock.Advance(TimeSpan.FromSeconds(17));
        AcmeResponse second = await PostSignedWithAsync(client, "AAAAAAAAAAAAAAAAAAAAAA");

        Assert.Equal(HttpStatusCode.BadRequest, first.StatusCode);
        Assert.Contains("badNonce", first.Body, StringComparison.Ordinal);
        Assert.NotNull(first.ReplayNonce);
        Assert.Equal(HttpStatusCode.TooManyRequests, second.StatusCode);
        Assert.Equal("43", second.Header("Retry-After"));
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:rateLimited","detail":"Too many requests from this address; retry after 43 seconds. This limit applies per ACME Server node.","status":429}""",
            second.Body);
        Assert.Null(second.ReplayNonce);
    }

    [Fact]
    public async Task A_request_with_no_nonce_at_all_spends_the_nonce_limit_too()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:Nonce:PermitLimit", "1");
        using AcmeTestClient client = new(harness);

        AcmeResponse first = await PostSignedWithAsync(client, nonce: null);
        AcmeResponse second = await PostSignedWithAsync(client, nonce: null);

        Assert.Contains("badNonce", first.Body, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.TooManyRequests, second.StatusCode);
    }

    [Fact]
    public async Task A_fetch_from_newNonce_and_a_badNonce_refusal_spend_one_window()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:Nonce:PermitLimit", "3");
        using AcmeTestClient client = new(harness);

        await client.NewNonceAsync(TestContext.Current.CancellationToken);
        AcmeResponse firstStale = await PostSignedWithAsync(client, "AAAAAAAAAAAAAAAAAAAAAA");
        AcmeResponse secondStale = await PostSignedWithAsync(client, "AAAAAAAAAAAAAAAAAAAAAA");
        HttpResponseMessage fetch = await client.Http.SendAsync(
            new HttpRequestMessage(HttpMethod.Head, AcmeTestClient.NewNonceUrl),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, firstStale.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, secondStale.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, fetch.StatusCode);
        Assert.False(fetch.Headers.Contains("Replay-Nonce"));
    }

    [Fact]
    public async Task A_POST_that_consumed_a_nonce_gets_the_next_one_without_spending_a_permit()
    {
        // The nonce it used is gone and the one it gets takes its place, so the nonce table is no
        // larger for it: a client chaining every request on the last response's nonce fetches
        // from newNonce once, however busy it is.
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:Nonce:PermitLimit", "1");
        using AcmeTestClient client = new(harness);
        string? nonce = await client.NewNonceAsync(TestContext.Current.CancellationToken);

        for (int request = 0; request < 5; request++)
        {
            AcmeResponse response = await PostSignedWithAsync(client, nonce);

            Assert.True(response.StatusCode is HttpStatusCode.Created or HttpStatusCode.OK, response.Body);
            nonce = response.ReplayNonce;
        }
    }

    [Fact]
    public async Task The_off_switch_lifts_every_limit()
    {
        using AcmeServerHarness harness = Harness()
            .WithSetting("Acme:RateLimiting:Enabled", "false")
            .WithSetting("Acme:RateLimiting:NewAccount:PermitLimit", "1")
            .WithSetting("Acme:RateLimiting:Nonce:PermitLimit", "1")
            .WithSetting("Acme:RateLimiting:NewOrder:PermitLimit", "1")
            .WithSetting("Acme:RateLimiting:VerificationFailure:PermitLimit", "1");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        for (int attempt = 0; attempt < 3; attempt++)
        {
            AcmeResponse registration = await RegisterWithFreshKeyAsync(harness);
            AcmeResponse order = await OrderAsync(client, $"host{attempt}.example.test");
            AcmeResponse garbage = await PostGarbageAsync(harness);

            Assert.Equal(HttpStatusCode.Created, registration.StatusCode);
            Assert.Equal(HttpStatusCode.Created, order.StatusCode);
            Assert.Equal(HttpStatusCode.BadRequest, garbage.StatusCode);
        }
    }

    [Fact]
    public async Task Limits_are_per_client_address()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:NewAccount:PermitLimit", "1");

        AcmeResponse first = await RegisterWithFreshKeyAsync(harness);
        AcmeResponse sameAddress = await RegisterWithFreshKeyAsync(harness);
        harness.RemoteIpAddress = IPAddress.Parse("203.0.113.11");
        AcmeResponse otherAddress = await RegisterWithFreshKeyAsync(harness);

        Assert.Equal(HttpStatusCode.Created, first.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, sameAddress.StatusCode);
        Assert.Equal(HttpStatusCode.Created, otherAddress.StatusCode);
    }

    [Theory]
    [InlineData("X-Forwarded-For", "198.51.100.1", "198.51.100.2")]
    [InlineData("Forwarded", "for=198.51.100.1", "for=198.51.100.2")]
    [InlineData("X-Real-IP", "198.51.100.1", "198.51.100.2")]
    public async Task A_forwarding_header_does_not_move_a_client_into_another_window(string header, string first, string second)
    {
        // Such a header says whatever its sender wrote; only the connection's address partitions.
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:NewAccount:PermitLimit", "1");
        using AcmeTestClient firstClient = new(harness);
        using AcmeTestClient secondClient = new(harness);
        firstClient.Http.DefaultRequestHeaders.Add(header, first);
        secondClient.Http.DefaultRequestHeaders.Add(header, second);

        AcmeResponse firstResponse = await firstClient.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse secondResponse = await secondClient.RegisterAsync(TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, firstResponse.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, secondResponse.StatusCode);
    }

    [Theory]
    [InlineData("2001:db8:1:2::1", "2001:db8:1:2:aaaa:bbbb:cccc:dddd")]
    [InlineData("192.0.2.1", "::ffff:192.0.2.1")]
    public async Task Addresses_that_share_a_partition_share_a_window(string first, string second)
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:NewAccount:PermitLimit", "1");

        harness.RemoteIpAddress = IPAddress.Parse(first);
        AcmeResponse firstResponse = await RegisterWithFreshKeyAsync(harness);
        harness.RemoteIpAddress = IPAddress.Parse(second);
        AcmeResponse secondResponse = await RegisterWithFreshKeyAsync(harness);

        Assert.Equal(HttpStatusCode.Created, firstResponse.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, secondResponse.StatusCode);
    }

    [Fact]
    public async Task IPv6_addresses_in_different_64_prefixes_do_not_share_a_window()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:NewAccount:PermitLimit", "1");

        harness.RemoteIpAddress = IPAddress.Parse("2001:db8:1:2::1");
        AcmeResponse first = await RegisterWithFreshKeyAsync(harness);
        harness.RemoteIpAddress = IPAddress.Parse("2001:db8:1:3::1");
        AcmeResponse other = await RegisterWithFreshKeyAsync(harness);

        Assert.Equal(HttpStatusCode.Created, first.StatusCode);
        Assert.Equal(HttpStatusCode.Created, other.StatusCode);
    }

    [Fact]
    public async Task Handler_limits_count_an_IPv6_client_per_64_prefix_too()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:Nonce:PermitLimit", "1");
        using HttpClient client = harness.CreateClient();

        harness.RemoteIpAddress = IPAddress.Parse("2001:db8:1:2::1");
        HttpResponseMessage first = await client.GetAsync("/acme/new-nonce", TestContext.Current.CancellationToken);
        harness.RemoteIpAddress = IPAddress.Parse("2001:db8:1:2::2");
        HttpResponseMessage second = await client.GetAsync("/acme/new-nonce", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NoContent, first.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, second.StatusCode);
    }

    [Fact]
    public async Task A_request_with_no_client_address_is_limited_too()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:NewAccount:PermitLimit", "1");
        harness.RemoteIpAddress = null;

        AcmeResponse first = await RegisterWithFreshKeyAsync(harness);
        AcmeResponse second = await RegisterWithFreshKeyAsync(harness);

        Assert.Equal(HttpStatusCode.Created, first.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, second.StatusCode);
    }

    [Fact]
    public async Task Order_placement_beyond_the_limit_is_refused_with_rateLimited_naming_the_Account()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:NewOrder:PermitLimit", "2");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse first = await OrderAsync(client, "one.example.test");
        AcmeResponse second = await OrderAsync(client, "two.example.test");
        harness.Clock.Advance(TimeSpan.FromMinutes(20));
        AcmeResponse third = await OrderAsync(client, "three.example.test");

        Assert.Equal(HttpStatusCode.Created, first.StatusCode);
        Assert.Equal(HttpStatusCode.Created, second.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, third.StatusCode);

        // The time left in the shipped window of three hours, twenty minutes into it.
        Assert.Equal("9600", third.Header("Retry-After"));
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:rateLimited","detail":"Too many requests from this Account; retry after 9600 seconds. This limit applies per ACME Server node.","status":429}""",
            third.Body);
    }

    [Fact]
    public async Task The_newOrder_limit_is_counted_against_the_Account_and_not_the_address()
    {
        // Every client machine registers a key of its own, so a per-Account limit costs a normal
        // deployment nothing even when a whole fleet shares one egress address.
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:NewOrder:PermitLimit", "1");
        using AcmeTestClient first = new(harness);
        using AcmeTestClient second = new(harness);
        await first.RegisterAsync(TestContext.Current.CancellationToken);
        await second.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse spent = await OrderAsync(first, "one.example.test");
        AcmeResponse refused = await OrderAsync(first, "two.example.test");
        AcmeResponse otherAccount = await OrderAsync(second, "three.example.test");

        Assert.Equal(HttpStatusCode.Created, spent.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.Equal(HttpStatusCode.Created, otherAccount.StatusCode);
    }

    [Fact]
    public async Task A_key_rollover_does_not_buy_a_fresh_newOrder_window()
    {
        // The limit is counted against the Account's identifier, not the thumbprint of the key it
        // is; a rollover changes the latter, so counting on it would make one key-change POST a
        // way to reset the window.
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:NewOrder:PermitLimit", "1");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await OrderAsync(client, "one.example.test");
        var rolled = AcmeSigningKey.Es256();
        await client.RollKeyAsync(rolled, TestContext.Current.CancellationToken);
        using AcmeTestClient rolledClient = client.WithKey(harness, rolled);

        AcmeResponse afterRollover = await OrderAsync(rolledClient, "two.example.test");

        Assert.Equal(HttpStatusCode.TooManyRequests, afterRollover.StatusCode);
    }

    [Fact]
    public async Task An_Order_refused_for_an_excluded_address_still_spends_a_permit()
    {
        // The permit is taken before the Identifier checks on purpose (ADR 0049). newOrder answers
        // synchronously whether an address is excluded, without sending a packet to it, so were a
        // refused Order free an Account could binary-search a deployment's ranges at no cost.
        using AcmeServerHarness harness = Harness()
            .WithSetting("Acme:RateLimiting:NewOrder:PermitLimit", "1")
            .WithList("Acme:Validation:DeniedConnectionTargets", "10.1.0.0/16");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse probe = await client.NewOrderAsync(
            """{"identifiers":[{"type":"ip","value":"10.1.2.3"}]}""",
            TestContext.Current.CancellationToken);
        AcmeResponse next = await OrderAsync(client, "www.example.test");

        Assert.Equal(HttpStatusCode.BadRequest, probe.StatusCode);
        Assert.Contains("excluded address", probe.Body, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.TooManyRequests, next.StatusCode);
    }

    private static Task<AcmeResponse> OrderOfAsync(AcmeTestClient client, string prefix, int count)
    {
        string names = string.Join(",", Enumerable.Range(0, count).Select(i => $$"""{"type":"dns","value":"{{prefix}}{{i}}.example.test"}"""));

        return client.NewOrderAsync($$"""{"identifiers":[{{names}}]}""", TestContext.Current.CancellationToken);
    }

    [Fact]
    public void An_address_may_order_four_thousand_Identifiers_in_three_hours_by_default()
    {
        RateLimitingOptions options = new();

        Assert.Equal(4000, options.NewOrderIdentifiers.PermitLimit);
        Assert.Equal(TimeSpan.FromHours(3), options.NewOrderIdentifiers.Window);
    }

    [Fact]
    public async Task The_Order_that_would_take_an_address_past_its_Identifier_budget_is_refused_with_rateLimited_and_a_Retry_After()
    {
        using AcmeServerHarness harness = Harness()
            .WithSetting("Logging:LogLevel:Default", "Information")
            .WithSetting("Acme:RateLimiting:NewOrderIdentifiers:PermitLimit", "150");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse first = await OrderOfAsync(client, "a", 100);
        harness.Clock.Advance(TimeSpan.FromMinutes(20));
        AcmeResponse tooMany = await OrderOfAsync(client, "b", 51);
        AcmeResponse fits = await OrderOfAsync(client, "c", 50);
        AcmeResponse none = await OrderOfAsync(client, "d", 1);

        Assert.Equal(HttpStatusCode.Created, first.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, tooMany.StatusCode);
        Assert.Equal("9600", tooMany.Header("Retry-After"));
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:rateLimited","detail":"Too many identifiers ordered from this address: the budget is 150 identifiers in 3 hours, and this order names 51, more than this address has left; retry after 9600 seconds. This limit applies per ACME Server node.","status":429}""",
            tooMany.Body);
        Assert.Equal(HttpStatusCode.Created, fits.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, none.StatusCode);

        // Logged where the budget decided it, and not a second time for the answer.
        Assert.DoesNotContain(harness.Log.Entries, entry => entry.Message.Contains("was answered 429", StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_Identifier_budget_is_counted_against_the_address_across_Accounts()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:NewOrderIdentifiers:PermitLimit", "100");
        using AcmeTestClient first = new(harness);
        using AcmeTestClient second = new(harness);
        await first.RegisterAsync(TestContext.Current.CancellationToken);
        await second.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse spent = await OrderOfAsync(first, "a", 100);
        AcmeResponse otherAccount = await OrderOfAsync(second, "b", 1);

        Assert.Equal(HttpStatusCode.Created, spent.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, otherAccount.StatusCode);
    }

    [Fact]
    public async Task A_reload_that_raises_the_Identifier_budget_reaches_an_address_already_over_it()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:NewOrderIdentifiers:PermitLimit", "100");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await OrderOfAsync(client, "a", 100);
        AcmeResponse refused = await OrderOfAsync(client, "b", 1);

        harness.ReloadConfiguration("Acme:RateLimiting:NewOrderIdentifiers:PermitLimit", "200");
        AcmeResponse afterwards = await OrderOfAsync(client, "c", 100);

        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.Equal(HttpStatusCode.Created, afterwards.StatusCode);
    }

    [Fact]
    public async Task A_reload_that_sets_the_Identifier_budget_below_a_maximal_Order_is_rejected_and_keeps_the_last_good_value()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:NewOrderIdentifiers:PermitLimit", "100");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        harness.ReloadConfiguration("Acme:RateLimiting:NewOrderIdentifiers:PermitLimit", "99");
        AcmeResponse maximal = await OrderOfAsync(client, "a", 100);

        Assert.Equal(HttpStatusCode.Created, maximal.StatusCode);
    }

    [Fact]
    public void The_validator_requires_the_Identifier_budget_to_admit_a_maximal_Order_and_names_both_numbers()
    {
        RateLimitingOptions options = new();
        options.NewOrderIdentifiers.PermitLimit = 99;

        Microsoft.Extensions.Options.ValidateOptionsResult low = new RateLimitingOptionsValidator().Validate(name: null, options);
        options.NewOrderIdentifiers.PermitLimit = 100;
        Microsoft.Extensions.Options.ValidateOptionsResult exact = new RateLimitingOptionsValidator().Validate(name: null, options);

        Assert.True(low.Failed);
        Assert.Equal(
            "Acme:RateLimiting:NewOrderIdentifiers:PermitLimit is 99 but must be at least 100, the most Identifiers one Order may " +
            "name; a lower budget would refuse a maximal Order from every address.",
            low.FailureMessage);
        Assert.True(exact.Succeeded);
    }

    [Fact]
    public async Task Switching_limiting_off_lifts_the_Identifier_budget_too()
    {
        using AcmeServerHarness harness = Harness()
            .WithSetting("Acme:RateLimiting:Enabled", "false")
            .WithSetting("Acme:RateLimiting:NewOrderIdentifiers:PermitLimit", "100");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        await OrderOfAsync(client, "a", 100);
        AcmeResponse more = await OrderOfAsync(client, "b", 1);

        Assert.Equal(HttpStatusCode.Created, more.StatusCode);
    }

    [Fact]
    public async Task Challenge_attempts_beyond_the_limit_are_refused()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:ChallengeAttempt:PermitLimit", "1");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await client.StartHttpChallengeAsync("one.example.test", TestContext.Current.CancellationToken);
        AcmeResponse order = await OrderAsync(client, "two.example.test");
        string authorizationUrl = RawJson.Strings(order.Body, "authorizations").Single();
        AcmeResponse authorization = await client.PostAsync(authorizationUrl, "", TestContext.Current.CancellationToken);
        AcmeChallenge second = AcmeTestClient.ChallengeOf(authorization.Body, "http-01");
        harness.Clock.Advance(TimeSpan.FromSeconds(17));

        AcmeResponse refused = await client.PostAsync(second.Url, "{}", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.Contains("this Account; retry after 43 seconds.", refused.Body, StringComparison.Ordinal);
        Assert.Equal("43", refused.Header("Retry-After"));
    }

    [Fact]
    public async Task Polling_a_Challenge_spends_no_permit_however_hard_a_client_polls()
    {
        // The permit is taken where a probe is actually queued. A POST-as-GET starts nothing, and
        // a re-POST to a Challenge already processing starts nothing either, so neither is
        // counted: a client that polls hard must never be throttled for it.
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:ChallengeAttempt:PermitLimit", "1");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge challenge = await client.StartHttpChallengeAsync("one.example.test", TestContext.Current.CancellationToken);

        for (int poll = 0; poll < 5; poll++)
        {
            AcmeResponse postAsGet = await client.PostAsync(challenge.Url, "", TestContext.Current.CancellationToken);
            AcmeResponse rePost = await client.PostAsync(challenge.Url, "{}", TestContext.Current.CancellationToken);

            Assert.Equal(HttpStatusCode.OK, postAsGet.StatusCode);
            Assert.Equal(HttpStatusCode.OK, rePost.StatusCode);
        }
    }

    [Fact]
    public async Task Key_rollovers_beyond_the_limit_are_refused_and_write_no_Audit_Event()
    {
        // Every rollover writes an Audit Event and an Account Key History row, so an Account
        // alternating between two keys would otherwise fill the audit channel at line rate.
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:KeyChange:PermitLimit", "2");
        using AcmeTestClient first = new(harness);
        await first.RegisterAsync(TestContext.Current.CancellationToken);
        using var secondKey = AcmeSigningKey.Es256();
        using var thirdKey = AcmeSigningKey.Es256();
        using var fourthKey = AcmeSigningKey.Es256();

        AcmeResponse once = await first.RollKeyAsync(secondKey, TestContext.Current.CancellationToken);
        using AcmeTestClient second = first.WithKey(harness, secondKey);
        AcmeResponse twice = await second.RollKeyAsync(thirdKey, TestContext.Current.CancellationToken);
        using AcmeTestClient third = second.WithKey(harness, thirdKey);
        harness.Clock.Advance(TimeSpan.FromHours(1));
        AcmeResponse refused = await third.RollKeyAsync(fourthKey, TestContext.Current.CancellationToken);
        AcmeResponse stillThird = await third.PostAsync(third.AccountUrl!, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, once.StatusCode);
        Assert.Equal(HttpStatusCode.OK, twice.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.Contains("this Account; retry after 82800 seconds.", refused.Body, StringComparison.Ordinal);

        // What is left of the shipped window of a day, an hour into it.
        Assert.Equal("82800", refused.Header("Retry-After"));
        Assert.NotNull(refused.ReplayNonce);
        Assert.Equal(HttpStatusCode.OK, stillThird.StatusCode);
        Assert.Equal(2, harness.AuditSink.Of(AuditEvents.AccountKeyRolledOver).Count);
    }

    [Fact]
    public async Task The_keyChange_window_is_the_Accounts_and_not_the_addresss()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:KeyChange:PermitLimit", "1");
        using AcmeTestClient client = new(harness);
        using AcmeTestClient other = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await other.RegisterAsync(TestContext.Current.CancellationToken);
        using var rolled = AcmeSigningKey.Es256();
        using var otherRolled = AcmeSigningKey.Es256();

        await client.RollKeyAsync(rolled, TestContext.Current.CancellationToken);
        AcmeResponse otherAccount = await other.RollKeyAsync(otherRolled, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, otherAccount.StatusCode);
    }

    [Fact]
    public async Task A_keyChange_refused_by_its_checks_spends_no_permit()
    {
        // The permit is taken just before the save; a request refused before it writes nothing,
        // so it is not what the limit is there to bound.
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:KeyChange:PermitLimit", "1");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        using var newKey = AcmeSigningKey.Es256();

        AcmeResponse sameKey = await client.RollKeyAsync(client.Key, TestContext.Current.CancellationToken);
        AcmeResponse rolled = await client.RollKeyAsync(newKey, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, sameKey.StatusCode);
        Assert.Equal(HttpStatusCode.OK, rolled.StatusCode);
    }

    [Fact]
    public async Task A_JWS_that_does_not_verify_beyond_the_limit_is_refused_before_it_is_read()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:VerificationFailure:PermitLimit", "2");

        AcmeResponse first = await PostGarbageAsync(harness);
        AcmeResponse second = await PostGarbageAsync(harness);
        harness.Clock.Advance(TimeSpan.FromSeconds(17));
        AcmeResponse third = await PostGarbageAsync(harness);

        Assert.Equal(HttpStatusCode.BadRequest, first.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, second.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, third.StatusCode);
        Assert.Contains("this address; retry after 43 seconds.", third.Body, StringComparison.Ordinal);

        // Refused before the JWS was read, and told what is left of the window of a minute.
        Assert.Equal("43", third.Header("Retry-After"));

        // A refusal that is counted carries a nonce like any POST's; one refused unread does not,
        // or a caller over the window could go on minting a row with every request (ADR 0065).
        Assert.NotNull(second.ReplayNonce);
        Assert.Null(third.ReplayNonce);
    }

    [Fact]
    public async Task A_correct_client_never_spends_a_verification_failure_permit()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:VerificationFailure:PermitLimit", "1");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        for (int request = 0; request < 5; request++)
        {
            AcmeResponse order = await OrderAsync(client, $"host{request}.example.test");

            Assert.Equal(HttpStatusCode.Created, order.StatusCode);
        }
    }

    [Fact]
    public async Task A_stale_nonce_is_not_counted_as_a_verification_failure()
    {
        // RFC 8555 §6.5 requires the client to retry with a fresh nonce, so a busy correct client
        // produces badNonce steadily and must not be throttled for it.
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:VerificationFailure:PermitLimit", "1");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        for (int retry = 0; retry < 3; retry++)
        {
            AcmeResponse stale = await client.PostAsync(
                AcmeTestClient.NewOrderUrl,
                """{"identifiers":[{"type":"dns","value":"www.example.test"}]}""",
                TestContext.Current.CancellationToken,
                builder => builder.Nonce = "AAAAAAAAAAAAAAAAAAAAAA");

            Assert.Equal(HttpStatusCode.BadRequest, stale.StatusCode);
            Assert.Contains("badNonce", stale.Body, StringComparison.Ordinal);
        }

        // The window is untouched, so a correct request still goes through.
        AcmeResponse order = await OrderAsync(client, "www.example.test");

        Assert.Equal(HttpStatusCode.Created, order.StatusCode);
    }

    [Fact]
    public async Task Revoking_a_certificate_this_ACME_Server_did_not_issue_beyond_the_limit_is_refused()
    {
        // revokeCert takes the certificate's own key, so this path needs no Account at all: any
        // key over any certificate reaches the refusal, and that refusal is an Audit Event which
        // would otherwise be mintable at line rate.
        using AcmeServerHarness harness = Harness()
            .WithSetting("Logging:LogLevel:Default", "Information")
            .WithSetting("Acme:RateLimiting:RevocationRefusal:PermitLimit", "2");

        AcmeResponse first = await RevokeAStrangersCertificateAsync(harness);
        AcmeResponse second = await RevokeAStrangersCertificateAsync(harness);
        harness.Clock.Advance(TimeSpan.FromSeconds(17));
        AcmeResponse third = await RevokeAStrangersCertificateAsync(harness);

        Assert.Equal(HttpStatusCode.NotFound, first.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, second.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, third.StatusCode);
        Assert.Contains("this address; retry after 43 seconds.", third.Body, StringComparison.Ordinal);
        Assert.Equal("43", third.Header("Retry-After"));

        // The limit refused before the lookup, so the third request wrote no Audit Event, which
        // is the whole point of counting this refusal.
        Assert.Equal(2, harness.AuditSink.Of(AuditEvents.RevocationRefused).Count);

        // The refusal is logged where the limit decided it, once.
        LogCaptureEntry refused = Assert.Single(harness.Log.Entries, entry => entry.Message.Contains("rate limit refused", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Information, refused.Level);
        Assert.Equal("The RevocationRefusal rate limit refused a request: this address has spent its window on this node.", refused.Message);
        Assert.DoesNotContain(harness.Log.Entries, entry => entry.Message.Contains("was answered 429", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("2001:db8:1:2::1", "2001:db8:1:2:aaaa:bbbb:cccc:dddd")]
    [InlineData("192.0.2.1", "::ffff:192.0.2.1")]
    public async Task Revocation_refusals_from_addresses_that_share_a_partition_share_a_window(string first, string second)
    {
        // A host routes its whole /64, so a limit counted per full IPv6 address would never bind
        // a client that moves to a new address within it after each window (ADR 0049).
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:RevocationRefusal:PermitLimit", "1");

        harness.RemoteIpAddress = IPAddress.Parse(first);
        AcmeResponse firstResponse = await RevokeAStrangersCertificateAsync(harness);
        harness.RemoteIpAddress = IPAddress.Parse(second);
        AcmeResponse secondResponse = await RevokeAStrangersCertificateAsync(harness);

        Assert.Equal(HttpStatusCode.NotFound, firstResponse.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, secondResponse.StatusCode);
    }

    [Theory]
    [InlineData("192.0.2.1", "192.0.2.2")]
    [InlineData("2001:db8:1:2::1", "2001:db8:1:3::1")]
    public async Task Revocation_refusals_from_addresses_in_different_partitions_do_not_share_a_window(string first, string second)
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:RevocationRefusal:PermitLimit", "1");

        harness.RemoteIpAddress = IPAddress.Parse(first);
        AcmeResponse firstResponse = await RevokeAStrangersCertificateAsync(harness);
        harness.RemoteIpAddress = IPAddress.Parse(second);
        AcmeResponse secondResponse = await RevokeAStrangersCertificateAsync(harness);

        Assert.Equal(HttpStatusCode.NotFound, firstResponse.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, secondResponse.StatusCode);
    }

    [Fact]
    public async Task A_revocation_performed_spends_no_refusal_permit()
    {
        // A compromise response revoking many certificates at once is legitimate traffic, so only
        // the refusal is counted.
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:RevocationRefusal:PermitLimit", "1");
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        using X509Certificate2 certificate = await client.ObtainCertificateAsync(
            harness, key, TestContext.Current.CancellationToken, "www.example.test");

        AcmeResponse revoked = await client.PostAsync(
            AcmeServerHarness.BaseUrl + "/acme/revoke-cert",
            $$"""{"certificate":"{{Base64Url.EncodeToString(certificate.RawData)}}"}""",
            TestContext.Current.CancellationToken);
        AcmeResponse stranger = await RevokeAStrangersCertificateAsync(harness);

        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, stranger.StatusCode);
    }

    [Fact]
    public async Task Parallel_revocation_refusals_write_no_more_Audit_Events_than_the_limit_allows()
    {
        // Every request of the burst is held at the Issuance Record lookup until all of them are
        // there, so each one has looked at a window that still had permits before any refusal is
        // counted: the interleaving a burst at the start of a window produces.
        const int requests = 8;
        LookupBarrier barrier = new("IssuanceRecords", requests);
        using AcmeServerHarness harness = Harness()
            .WithSetting("Acme:RateLimiting:RevocationRefusal:PermitLimit", "2")
            .WithDatabaseInterceptor(barrier)
            .WithConnectionPerContext();
        List<Func<Task<AcmeResponse>>> burst = [.. Enumerable.Range(0, requests).Select(_ => PrepareStrangersRevocation(harness))];

        AcmeResponse[] responses = await barrier.SendAsync(burst);

        Assert.Equal(2, harness.AuditSink.Of(AuditEvents.RevocationRefused).Count);
        Assert.Equal(2, responses.Count(response => response.StatusCode is HttpStatusCode.NotFound));
        Assert.All(
            responses.Where(response => response.StatusCode is not HttpStatusCode.NotFound),
            refused =>
            {
                Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
                Assert.Contains("urn:ietf:params:acme:error:rateLimited", refused.Body, StringComparison.Ordinal);
                Assert.Equal("60", refused.Header("Retry-After"));
            });
    }

    [Fact]
    public async Task Parallel_verification_failures_are_answered_as_failures_no_more_often_than_the_limit_allows()
    {
        // Every request of the burst is held at the Account lookup its 'kid' asks for, until all
        // of them are there: each has looked at a window that still had permits before any
        // failure is counted.
        const int requests = 8;
        LookupBarrier barrier = new("Accounts", requests);
        using AcmeServerHarness harness = Harness()
            .WithSetting("Acme:RateLimiting:VerificationFailure:PermitLimit", "2")
            .WithDatabaseInterceptor(barrier)
            .WithConnectionPerContext();
        List<AcmeTestClient> clients = [.. Enumerable.Range(0, requests).Select(_ => new AcmeTestClient(harness)
        {
            AccountUrl = AcmeServerHarness.BaseUrl + "/acme/account/AAAAAAAAAAAAAAAAAAAAAA",
        })];

        try
        {
            AcmeResponse[] responses = await barrier.SendAsync(
                clients.Select<AcmeTestClient, Func<Task<AcmeResponse>>>(client => () => OrderAsync(client, "www.example.test")));

            Assert.Equal(2, responses.Count(response => response.Body.Contains("accountDoesNotExist", StringComparison.Ordinal)));
            Assert.All(
                responses.Where(response => !response.Body.Contains("accountDoesNotExist", StringComparison.Ordinal)),
                refused =>
                {
                    Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
                    Assert.Contains("urn:ietf:params:acme:error:rateLimited", refused.Body, StringComparison.Ordinal);
                    Assert.Equal("60", refused.Header("Retry-After"));

                    // Refused by the limit, so it carries no nonce: a nonce is a row (ADR 0065).
                    Assert.Null(refused.ReplayNonce);
                });
        }
        finally
        {
            clients.ForEach(client => client.Dispose());
        }
    }

    /// <summary>
    /// The certificate and key of <see cref="RevokeAStrangersCertificateAsync"/>, made up front, and
    /// the request that asks for its revocation, to be sent later: so that a burst of them is sent
    /// at once rather than one by one as each certificate is made.
    /// </summary>
    private static Func<Task<AcmeResponse>> PrepareStrangersRevocation(AcmeServerHarness harness)
    {
        ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = harness.CertificationAuthorityClient.IssueBesideAcme(
            CertificateSigningRequests.WithoutSubject(key, "intranet.example.test"));

        return async () =>
        {
            using (key)
            using (certificate)
            using (AcmeTestClient holder = new(harness, AcmeSigningKey.FromEcdsa(key)))
            {
                return await holder.PostAsync(
                    AcmeServerHarness.BaseUrl + "/acme/revoke-cert",
                    $$"""{"certificate":"{{Base64Url.EncodeToString(certificate.RawData)}}"}""",
                    TestContext.Current.CancellationToken);
            }
        };
    }

    [Fact]
    public async Task A_reload_that_raises_the_middleware_limit_reaches_an_address_already_limited()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:NewAccount:PermitLimit", "1");
        await RegisterWithFreshKeyAsync(harness);
        harness.Clock.Advance(TimeSpan.FromMinutes(20));
        AcmeResponse refused = await RegisterWithFreshKeyAsync(harness);

        harness.ReloadConfiguration("Acme:RateLimiting:NewAccount:PermitLimit", "2");
        AcmeResponse afterReload = await RegisterWithFreshKeyAsync(harness);
        AcmeResponse beyond = await RegisterWithFreshKeyAsync(harness);

        // The reload added the one permit the new limit has more to the open window, not a fresh one.
        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.Equal(HttpStatusCode.Created, afterReload.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, beyond.StatusCode);
        Assert.Equal("9600", beyond.Header("Retry-After"));
    }

    [Fact]
    public async Task A_reload_that_lowers_the_middleware_limit_reaches_an_address_already_known()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:NewAccount:PermitLimit", "5");
        AcmeResponse before = await RegisterWithFreshKeyAsync(harness);
        AcmeResponse alsoBefore = await RegisterWithFreshKeyAsync(harness);
        harness.Clock.Advance(TimeSpan.FromMinutes(20));

        harness.ReloadConfiguration("Acme:RateLimiting:NewAccount:PermitLimit", "1");
        AcmeResponse first = await RegisterWithFreshKeyAsync(harness);

        // The address has already taken more than the new limit, so it is refused at once, in the
        // window it opened before the reload.
        Assert.Equal(HttpStatusCode.Created, before.StatusCode);
        Assert.Equal(HttpStatusCode.Created, alsoBefore.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, first.StatusCode);
        Assert.Equal("9600", first.Header("Retry-After"));
    }

    [Fact]
    public async Task A_reload_of_an_unrelated_setting_gives_an_address_already_limited_no_fresh_window()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:NewAccount:PermitLimit", "1");
        await RegisterWithFreshKeyAsync(harness);
        harness.Clock.Advance(TimeSpan.FromMinutes(20));

        harness.ReloadConfiguration("Logging:LogLevel:Default", "Debug");
        AcmeResponse afterwards = await RegisterWithFreshKeyAsync(harness);

        Assert.Equal(HttpStatusCode.TooManyRequests, afterwards.StatusCode);
        Assert.Equal("9600", afterwards.Header("Retry-After"));
    }

    [Fact]
    public async Task Switching_limiting_off_by_a_reload_reaches_an_address_already_limited()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:NewAccount:PermitLimit", "1");
        await RegisterWithFreshKeyAsync(harness);
        AcmeResponse refused = await RegisterWithFreshKeyAsync(harness);

        harness.ReloadConfiguration("Acme:RateLimiting:Enabled", "false");
        AcmeResponse afterwards = await RegisterWithFreshKeyAsync(harness);

        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.Equal(HttpStatusCode.Created, afterwards.StatusCode);
    }

    [Fact]
    public async Task A_reload_that_raises_a_handler_limit_reaches_an_Account_already_limited()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:NewOrder:PermitLimit", "1");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await OrderAsync(client, "one.example.test");
        AcmeResponse refused = await OrderAsync(client, "two.example.test");

        harness.ReloadConfiguration("Acme:RateLimiting:NewOrder:PermitLimit", "2");
        AcmeResponse afterwards = await OrderAsync(client, "three.example.test");

        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.Equal(HttpStatusCode.Created, afterwards.StatusCode);
    }

    [Fact]
    public async Task Switching_limiting_off_by_a_reload_reaches_an_Account_already_limited()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:NewOrder:PermitLimit", "1");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await OrderAsync(client, "one.example.test");
        AcmeResponse refused = await OrderAsync(client, "two.example.test");

        harness.ReloadConfiguration("Acme:RateLimiting:Enabled", "false");
        AcmeResponse afterwards = await OrderAsync(client, "three.example.test");

        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.Equal(HttpStatusCode.Created, afterwards.StatusCode);
    }

    [Fact]
    public async Task A_reload_that_raises_a_failure_limit_reaches_an_address_already_over_it()
    {
        // The failure limit looks at its window without taking a permit, the other way a handler
        // limiter reads its partition.
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:VerificationFailure:PermitLimit", "1");
        await PostGarbageAsync(harness);
        AcmeResponse refused = await PostGarbageAsync(harness);

        harness.ReloadConfiguration("Acme:RateLimiting:VerificationFailure:PermitLimit", "5");
        AcmeResponse afterwards = await PostGarbageAsync(harness);

        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, afterwards.StatusCode);
    }

    /// <summary>
    /// Sends a burst and holds every query of the table named until each request of it is
    /// accounted for, then lets them all go at once. A request is accounted for when it reaches
    /// the query, or when it ends without having reached it, the way one that failed earlier
    /// does: so the burst is released as soon as nothing more can arrive, however slowly the
    /// requests get there, and a request that never comes fails the test by its answer rather
    /// than by a clock.
    /// </summary>
    private sealed class LookupBarrier(string table, int requests) : DbCommandInterceptor
    {
        private readonly TaskCompletionSource _released = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly Lock _gate = new();
        private int _accountedFor;
        private volatile bool _armed;

        public async Task<AcmeResponse[]> SendAsync(IEnumerable<Func<Task<AcmeResponse>>> burst)
        {
            _armed = true;

            return await Task.WhenAll(burst.Select(async send =>
            {
                try
                {
                    return await send();
                }
                finally
                {
                    // Before the release only a request that never reached the query can end, since
                    // one that did is still held; after it, the count no longer matters.
                    AccountForOne();
                }
            }));
        }

        public override async ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default)
        {
            if (_armed && command.CommandText.Contains(table, StringComparison.Ordinal))
            {
                AccountForOne();
                await _released.Task.WaitAsync(cancellationToken);
            }

            return result;
        }

        private void AccountForOne()
        {
            lock (_gate)
            {
                if (!_released.Task.IsCompleted && ++_accountedFor == requests)
                {
                    _released.SetResult();
                }
            }
        }
    }
}
