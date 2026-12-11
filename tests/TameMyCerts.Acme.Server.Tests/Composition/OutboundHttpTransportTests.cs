using System.Net;
using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Validation;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Server.Tests.Composition;

/// <summary>
/// The http-01 transport on real sockets: the connection goes to an address that was vetted, and
/// only to one, as <c>docs/operations/security.md</c> says (ADR 0044).
/// </summary>
/// <remarks>
/// <see cref="PinnedAddressConnector"/> and <see cref="OutboundHttpProbe"/> are adapters, excluded
/// from coverage (ADR 0010), so the unit tier only sees what they are handed. These tests compose
/// the probe as <c>AcmeServerServiceCollectionExtensions</c> does and point it at listeners on two
/// loopback addresses, so that which address a fetch reached is the listener that answered. Each
/// test composes its own, so no test fetches over a connection another one left in the pool.
/// </remarks>
public sealed class OutboundHttpTransportTests
{
    /// <summary>
    /// A budget like the one the adapter made for itself before it required one: the system clock,
    /// no attempt limit, ended by <paramref name="cancellationToken"/>.
    /// </summary>
    private static ValidationAttemptBudget Budget(CancellationToken cancellationToken) =>
        new(TimeProvider.System, Timeout.InfiniteTimeSpan, cancellationToken);

    private static readonly IPAddress s_first = IPAddress.Parse("127.0.0.1");
    private static readonly IPAddress s_second = IPAddress.Parse("127.0.0.2");

    [Fact]
    public async Task Connects_to_the_vetted_address_whatever_the_URL_host_would_reach()
    {
        // The URL's host is an address literal the handler would dial as it stands; the vetted
        // address is another one. The connection must go where the policy judged, not where the
        // name leads.
        (LoopbackHttpListener vetted, LoopbackHttpListener named) = LoopbackHttpListener.StartPair(s_first, s_second);
        using (vetted)
        using (named)
        using (ServiceProvider services = ComposedAsInProduction())
        {
            OutboundHttpResponse response = await Probe(services).FetchAsync(
                new OutboundHttpTarget(new Uri($"http://{s_second}:{vetted.Port}/.well-known/acme-challenge/token"), [s_first], Budget(TestContext.Current.CancellationToken)),
                TestContext.Current.CancellationToken);

            Assert.Equal("first", response.Body);
            Assert.Equal(0, named.Connections);
        }
    }

    [Fact]
    public async Task Connects_to_a_vetted_name_without_resolving_it()
    {
        // A name under .test resolves nowhere (RFC 6761 §6.2). It is reached anyway, because the
        // connector dials what the request carries and never looks the name up.
        using var vetted = LoopbackHttpListener.Start(s_first, 0, "first");
        using ServiceProvider services = ComposedAsInProduction();

        OutboundHttpResponse response = await Probe(services).FetchAsync(
            new OutboundHttpTarget(new Uri($"http://www.example.test:{vetted.Port}/.well-known/acme-challenge/token"), [s_first], Budget(TestContext.Current.CancellationToken)),
            TestContext.Current.CancellationToken);

        Assert.Equal(200, response.StatusCode);
        Assert.Equal("first", response.Body);
    }

    [Fact]
    public async Task Prefers_a_vetted_IPv6_address_to_a_vetted_IPv4_address()
    {
        // ADR 0044, as Boulder does it: the first IPv6 address first, whatever order the platform
        // gave them in.
        (LoopbackHttpListener ipv4, LoopbackHttpListener ipv6) = LoopbackHttpListener.StartPair(s_first, IPAddress.IPv6Loopback);
        using (ipv4)
        using (ipv6)
        using (ServiceProvider services = ComposedAsInProduction())
        {
            OutboundHttpResponse response = await Probe(services).FetchAsync(
                new OutboundHttpTarget(new Uri($"http://www.example.test:{ipv4.Port}/"), [s_first, IPAddress.IPv6Loopback], Budget(TestContext.Current.CancellationToken)),
                TestContext.Current.CancellationToken);

            Assert.Equal("second", response.Body);
            Assert.Equal(0, ipv4.Connections);
        }
    }

    [Fact]
    public async Task Falls_back_to_the_vetted_IPv4_address_when_the_IPv6_address_refuses()
    {
        using var ipv4 = LoopbackHttpListener.Start(s_first, 0, "first");
        using ServiceProvider services = ComposedAsInProduction();

        OutboundHttpResponse response = await Probe(services).FetchAsync(
            new OutboundHttpTarget(new Uri($"http://www.example.test:{ipv4.Port}/"), [IPAddress.IPv6Loopback, s_first], Budget(TestContext.Current.CancellationToken)),
            TestContext.Current.CancellationToken);

        Assert.Equal("first", response.Body);
    }

    [Fact]
    public async Task Reports_the_fallback_to_the_attempt_that_handed_down_a_report()
    {
        // The failure class an attempt is given needs the address it connected to and how the one
        // before it failed, which only the connector sees (ADR 0009, the egress aggregator).
        using var ipv4 = LoopbackHttpListener.Start(s_first, 0, "first");
        using ServiceProvider services = ComposedAsInProduction();
        ConnectionReport report = new();

        OutboundHttpResponse response = await Probe(services).FetchAsync(
            new OutboundHttpTarget(new Uri($"http://www.example.test:{ipv4.Port}/"), [IPAddress.IPv6Loopback, s_first], Budget(TestContext.Current.CancellationToken), report),
            TestContext.Current.CancellationToken);

        Assert.Equal("first", response.Body);
        Assert.Equal(s_first, report.Address);
        Assert.True(report.Connected);
        Assert.Equal(ValidationAttemptClass.Refused, report.EarlierAddressFailure);
    }

    [Fact]
    public async Task Dials_again_for_a_Validation_whose_vetted_addresses_differ_from_the_last_one_for_that_host()
    {
        // Two Validations for one host and port: the name resolved to the first address when the
        // first was judged and to the second when the second was. The handler pools connections
        // per scheme, host and port and does not call the connector for a pooled one, so this
        // asserts that the second fetch does not ride the first one's socket to an address that
        // was not vetted for it (#921).
        (LoopbackHttpListener first, LoopbackHttpListener second) = LoopbackHttpListener.StartPair(s_first, s_second);
        using (first)
        using (second)
        using (ServiceProvider services = ComposedAsInProduction())
        {
            Uri url = new($"http://www.example.test:{first.Port}/.well-known/acme-challenge/token");

            OutboundHttpResponse before = await Probe(services).FetchAsync(
                new OutboundHttpTarget(url, [s_first], Budget(TestContext.Current.CancellationToken)),
                TestContext.Current.CancellationToken);
            OutboundHttpResponse after = await Probe(services).FetchAsync(
                new OutboundHttpTarget(url, [s_second], Budget(TestContext.Current.CancellationToken)),
                TestContext.Current.CancellationToken);

            Assert.Equal("first", before.Body);
            Assert.Equal("second", after.Body);
        }
    }

    [Fact]
    public async Task Dials_again_for_each_hop_of_one_Validation_and_reaches_the_end_of_the_chain()
    {
        // A redirect chain is one fetch per hop through the same probe, each with the addresses
        // the validator vetted for that hop. Every hop gets a connection of its own and an answer.
        using var vetted = LoopbackHttpListener.Start(s_first, 0, "first");
        using ServiceProvider services = ComposedAsInProduction();
        IOutboundHttpProbe probe = Probe(services);
        List<string> bodies = [];

        for (int hop = 0; hop < 3; hop++)
        {
            OutboundHttpResponse response = await probe.FetchAsync(
                new OutboundHttpTarget(new Uri($"http://www.example.test:{vetted.Port}/hop/{hop}"), [s_first], Budget(TestContext.Current.CancellationToken)),
                TestContext.Current.CancellationToken);
            bodies.Add(response.Body);
        }

        Assert.Equal(["first", "first", "first"], bodies);
        Assert.Equal(3, vetted.Connections);
    }

    [Fact]
    public void The_composed_client_names_the_major_and_minor_of_the_version_the_service_reports_and_accepts_any_media_type()
    {
        // #1255: the version a server owner reads in the User-Agent is the major and minor of the
        // one the service lifecycle audit event and the Certification Authority's request
        // attributes report, not a second one, and nothing more: the request goes to any host an
        // ACME client names, so neither the patch, the build, the commit nor a dirty tree shows.
        // The harness swaps the probe for a fake, but the client the production composition
        // configures for it is still registered under the probe's name.
        using AcmeServerHarness harness = new();
        using HttpClient client = harness.Services.GetRequiredService<IHttpClientFactory>().CreateClient(nameof(IOutboundHttpProbe));
        Version assembly = typeof(ServiceLifecycleAuditor).Assembly.GetName().Version!;
        string userAgent = client.DefaultRequestHeaders.UserAgent.ToString();

        Assert.Equal($"TameMyCerts-ACME-Server/{assembly.Major}.{assembly.Minor}", userAgent);
        Assert.Matches(@"^TameMyCerts-ACME-Server/\d+\.\d+$", userAgent);
        Assert.StartsWith(userAgent["TameMyCerts-ACME-Server/".Length..] + ".", ServiceLifecycleAuditor.Version, StringComparison.Ordinal);
        Assert.DoesNotContain("+", userAgent, StringComparison.Ordinal);
        Assert.DoesNotContain("dirty", userAgent, StringComparison.Ordinal);
        Assert.DoesNotContain(ServiceLifecycleAuditor.Version, userAgent, StringComparison.Ordinal);
        Assert.Equal("*/*", client.DefaultRequestHeaders.Accept.ToString());
    }

    /// <summary>The two lines of <c>AcmeServerServiceCollectionExtensions</c> that register the probe.</summary>
    private static ServiceProvider ComposedAsInProduction()
    {
        ServiceCollection services = new();
        services.AddHttpClient<IOutboundHttpProbe, OutboundHttpProbe>(
                client => OutboundHttpPolicy.Configure(client, ServiceLifecycleAuditor.AssemblyVersion))
            .ConfigurePrimaryHttpMessageHandler(OutboundHttpPolicy.CreateHandler);

        return services.BuildServiceProvider();
    }

    /// <summary>A probe of its own per Validation, as each scope of the Validation work unit resolves one.</summary>
    private static IOutboundHttpProbe Probe(ServiceProvider services)
    {
        using IServiceScope scope = services.CreateScope();

        return scope.ServiceProvider.GetRequiredService<IOutboundHttpProbe>();
    }
}
