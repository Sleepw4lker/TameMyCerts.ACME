using System.Data.Common;
using Microsoft.EntityFrameworkCore.Diagnostics;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// A recently validated name is not validated again: repeated Orders in the same week reuse the
/// valid Authorization, and a client sees the Order ready the moment it is placed.
/// </summary>
public sealed class AuthorizationReuseTests
{
    private const string DnsName = "www.example.test";
    private const string OrderPayload = """{"identifiers":[{"type":"dns","value":"www.example.test"}]}""";

    private const string TwoNamePayload =
        """{"identifiers":[{"type":"dns","value":"www.example.test"},{"type":"dns","value":"other.example.test"}]}""";

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    [Fact]
    public async Task A_valid_Authorization_within_the_reuse_window_is_reused_and_the_new_Order_is_ready_at_once()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge validated = await client.ProveControlOverHttpAsync(harness, DnsName, TestContext.Current.CancellationToken);

        // The first Order is still open on day 6 and would be handed back for the very same request
        // (ADR 0077), so the new Order names one more name; the proven one is reused all the same.
        harness.Clock.Advance(TimeSpan.FromDays(6));
        AcmeResponse repeat = await client.NewOrderAsync(
            """{"identifiers":[{"type":"dns","value":"www.example.test"},{"type":"dns","value":"other.example.test"}]}""",
            TestContext.Current.CancellationToken);

        Assert.StartsWith("""{"status":"pending",""", repeat.Body);
        Assert.Contains(validated.AuthorizationUrl!, RawJson.Strings(repeat.Body, "authorizations"));
        Assert.Single(harness.OutboundHttpProbe.Requests);
    }

    [Fact]
    public void An_Authorization_must_have_21_hours_left_to_be_reused()
    {
        // An eighth of the Order lifetime, clamped to between one and 24 hours, as Boulder does.
        Assert.Equal(TimeSpan.FromHours(21), Authorization.MinimumRemainingForReuse);
    }

    [Fact]
    public async Task An_Authorization_with_just_enough_lifetime_left_is_reused()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge validated = await client.ProveControlOverHttpAsync(harness, DnsName, TestContext.Current.CancellationToken);

        // The first Order would be handed back for the very same request (ADR 0077), hence two names.
        harness.Clock.Advance(Authorization.ValidLifetime - Authorization.MinimumRemainingForReuse - TimeSpan.FromMinutes(1));
        AcmeResponse repeat = await client.NewOrderAsync(TwoNamePayload, TestContext.Current.CancellationToken);

        Assert.Contains(validated.AuthorizationUrl!, RawJson.Strings(repeat.Body, "authorizations"));
    }

    [Fact]
    public async Task An_Authorization_about_to_expire_is_not_reused_so_the_Order_cannot_turn_invalid_before_the_client_finalizes()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge validated = await client.ProveControlOverHttpAsync(harness, DnsName, TestContext.Current.CancellationToken);

        harness.Clock.Advance(Authorization.ValidLifetime - Authorization.MinimumRemainingForReuse + TimeSpan.FromMinutes(1));
        AcmeResponse repeat = await client.NewOrderAsync(TwoNamePayload, TestContext.Current.CancellationToken);

        Assert.StartsWith("""{"status":"pending",""", repeat.Body);
        Assert.DoesNotContain(validated.AuthorizationUrl!, repeat.Body);
    }

    [Fact]
    public async Task An_Authorization_past_its_reuse_window_is_not_reused()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge validated = await client.ProveControlOverHttpAsync(harness, DnsName, TestContext.Current.CancellationToken);

        harness.Clock.Advance(TimeSpan.FromDays(7));
        AcmeResponse repeat = await client.NewOrderAsync(OrderPayload, TestContext.Current.CancellationToken);

        Assert.StartsWith("""{"status":"pending",""", repeat.Body);
        Assert.DoesNotContain(validated.AuthorizationUrl!, repeat.Body);
    }

    [Fact]
    public async Task A_pending_Authorization_is_not_reused()
    {
        // Two Orders for one name in flight at once each get their own Authorization; only proven
        // control is worth sharing. The second Order names one more name, because the very same
        // request would be answered with the first Order (ADR 0077).
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse first = await client.NewOrderAsync(OrderPayload, TestContext.Current.CancellationToken);

        AcmeResponse second = await client.NewOrderAsync(
            """{"identifiers":[{"type":"dns","value":"www.example.test"},{"type":"dns","value":"other.example.test"}]}""",
            TestContext.Current.CancellationToken);

        Assert.DoesNotContain(RawJson.Strings(first.Body, "authorizations").Single(), second.Body);
    }

    [Fact]
    public async Task A_wildcard_Order_never_reuses_the_Authorization_of_its_base_name()
    {
        // RFC 8555 §7.1.3 and §8.4: control of example.test proved over http-01 says nothing about
        // *.example.test, which only DNS can prove. The wire document shows the base name with
        // "wildcard": true, but the Authorization is stored, and reused, under the wildcard name.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge validated = await client.ProveControlOverHttpAsync(harness, "example.test", TestContext.Current.CancellationToken);

        AcmeResponse wildcard = await client.NewOrderAsync(
            """{"identifiers":[{"type":"dns","value":"*.example.test"}]}""",
            TestContext.Current.CancellationToken);
        string authorizationUrl = RawJson.Strings(wildcard.Body, "authorizations").Single();
        AcmeResponse authorization = await client.PostAsync(authorizationUrl, "", TestContext.Current.CancellationToken);

        Assert.StartsWith("""{"status":"pending",""", wildcard.Body);
        Assert.NotEqual(validated.AuthorizationUrl, authorizationUrl);
        Assert.Contains("\"status\":\"pending\",\"expires\"", authorization.Body);
        Assert.Equal(["dns-01"], AcmeTestClient.ChallengeTypesOf(authorization.Body));
    }

    [Fact]
    public async Task Another_Account_never_reuses_an_Authorization()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient alice = new(harness);
        using AcmeTestClient bob = new(harness);
        await alice.RegisterAsync(TestContext.Current.CancellationToken);
        await bob.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge validated = await alice.ProveControlOverHttpAsync(harness, DnsName, TestContext.Current.CancellationToken);

        AcmeResponse bobsOrder = await bob.NewOrderAsync(OrderPayload, TestContext.Current.CancellationToken);

        Assert.StartsWith("""{"status":"pending",""", bobsOrder.Body);
        Assert.DoesNotContain(validated.AuthorizationUrl!, bobsOrder.Body);
    }

    [Fact]
    public async Task An_Order_of_100_Identifiers_reads_the_Authorizations_as_often_as_an_Order_of_one()
    {
        // Fleet tooling orders certificates with many names at once: the Authorizations to reuse
        // are looked up for all of them in one query, not one query per Identifier.
        int one = await AuthorizationReadsOfAnOrderAsync(1);
        int hundred = await AuthorizationReadsOfAnOrderAsync(Order.MaximumIdentifiers);

        Assert.Equal(one, hundred);
    }

    private static async Task<int> AuthorizationReadsOfAnOrderAsync(int names)
    {
        AuthorizationReads reads = new();
        using AcmeServerHarness harness = Harness().WithDatabaseInterceptor(reads);
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        string identifiers = string.Join(',', Enumerable.Range(0, names).Select(index => $$"""{"type":"dns","value":"host{{index}}.example.test"}"""));

        reads.Count = 0;
        AcmeResponse order = await client.NewOrderAsync($$"""{"identifiers":[{{identifiers}}]}""", TestContext.Current.CancellationToken);

        Assert.StartsWith("""{"status":"pending",""", order.Body);
        Assert.Equal(names, RawJson.Strings(order.Body, "authorizations").Count);

        return reads.Count;
    }

    /// <summary>Counts the queries that read the Authorizations table.</summary>
    private sealed class AuthorizationReads : DbCommandInterceptor
    {
        public int Count { get; set; }

        public override ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default)
        {
            if (command.CommandText.StartsWith("SELECT", StringComparison.Ordinal)
                && command.CommandText.Contains("Authorizations", StringComparison.Ordinal))
            {
                Count++;
            }

            return base.ReaderExecutingAsync(command, eventData, result, cancellationToken);
        }
    }
}
