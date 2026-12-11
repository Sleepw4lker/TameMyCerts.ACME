using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Security.Authentication;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Server.Administration;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Validation;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Server.Tests.Administration;

/// <summary>
/// The conditions of #1407 as the running ACME Server writes them (ADR 0009): a request failing
/// with an exception nothing handled (6590, once a day per exception type, cleared by 6591 a day after
/// the last), a request that arrived over a legacy TLS version (6390, once per process start), and Query Targets that exclude every
/// name server of the host's domain (6391 and 6392, checked at startup, on every reload and from the background cycle).
/// </summary>
public sealed class RemainingConditionsTests
{
    private const string Domain = "corp.contoso.test";
    private const string DeniedQueryTargets = "Acme:Validation:DeniedQueryTargets";

    private static AcmeServerHarness Harness(SslProtocols? protocol = null) =>
        new AcmeServerHarness { TlsProtocol = protocol }
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer"));

    // 6590

    [Fact]
    public async Task A_request_failing_with_an_exception_nothing_handled_is_6590_once_a_day_per_type_with_a_count()
    {
        using AcmeServerHarness harness = Harness();
        await using WebApplicationFactory<Program> factory = harness.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.AddSingleton<IStartupFilter>(new BreakingBodyStartupFilter())));
        using HttpClient client = factory.CreateClient();

        for (int request = 0; request < 3; request++)
        {
            using HttpResponseMessage failed = await PostAsync(client);
            Assert.Equal(HttpStatusCode.InternalServerError, failed.StatusCode);
        }

        AdminEvent reported = Assert.Single(harness.AdminEventSink.Of(AdminEvents.UnhandledExceptionsThrown));
        Assert.Equal("System.InvalidOperationException", reported.Field(AdminFieldNames.ExceptionType));
        Assert.Equal("request", reported.Field(AdminFieldNames.Operation));
        Assert.Equal("1", reported.Field(AdminFieldNames.Occurrences));

        harness.Clock.Advance(TimeSpan.FromHours(24));
        using HttpResponseMessage nextDay = await PostAsync(client);

        Assert.Equal(["1", "3"], harness.AdminEventSink.Of(AdminEvents.UnhandledExceptionsThrown).Select(written => written.Field(AdminFieldNames.Occurrences)));
    }

    [Fact]
    public async Task The_background_cycle_clears_6590_with_6591_a_day_after_its_last_exception_instead_of_repeating_it()
    {
        using AcmeServerHarness harness = Harness();
        await using WebApplicationFactory<Program> factory = harness.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.AddSingleton<IStartupFilter>(new BreakingBodyStartupFilter())));
        using HttpClient client = factory.CreateClient();
        using HttpResponseMessage failed = await PostAsync(client);
        AdminEvent reported = Assert.Single(harness.AdminEventSink.Of(AdminEvents.UnhandledExceptionsThrown));

        // A day on, the cycle's clear comes before the flush, which would otherwise repeat 6590. The
        // cycle is the one of the host that counted the exception.
        harness.Clock.Advance(TimeSpan.FromHours(24));
        await using (AsyncServiceScope scope = factory.Services.CreateAsyncScope())
        {
            await scope.ServiceProvider.GetRequiredService<IBackgroundCycle>().RunOnceAsync(TestContext.Current.CancellationToken);
        }

        Assert.Single(harness.AdminEventSink.Of(AdminEvents.UnhandledExceptionsThrown));
        AdminEvent cleared = Assert.Single(harness.AdminEventSink.Of(AdminEvents.UnhandledExceptionsSubsided));
        Assert.Equal(reported.Condition, cleared.Condition);
        Assert.Equal(reported.Field(AdminFieldNames.Since), cleared.Field(AdminFieldNames.Since));
        Assert.Equal("System.InvalidOperationException", cleared.Field(AdminFieldNames.ExceptionType));
        Assert.Equal("0", cleared.Field(AdminFieldNames.Occurrences));
    }

    [Fact]
    public async Task A_database_that_cannot_be_reached_is_not_a_defect_and_is_not_6590()
    {
        using AcmeServerHarness harness = new AcmeServerHarness().WithUnreachableDatabase();
        using HttpClient client = harness.CreateClient();

        using HttpResponseMessage response = await client.GetAsync("/acme/new-nonce", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.UnhandledExceptionsThrown));
    }

    private static Task<HttpResponseMessage> PostAsync(HttpClient client) =>
        client.PostAsync(
            AcmeServerHarness.BaseUrl + "/acme/new-account",
            new StringContent("{}", Encoding.UTF8, "application/jose+json"),
            TestContext.Current.CancellationToken);

    // 6390

#pragma warning disable CS0618, SYSLIB0039
    [SuppressMessage("Security", "CA5397:Do not use deprecated SslProtocols values", Justification = "Named here to be refused.")]
    private const SslProtocols Tls10 = SslProtocols.Tls;

    [SuppressMessage("Security", "CA5397:Do not use deprecated SslProtocols values", Justification = "Named here to be refused.")]
    private const SslProtocols Tls11 = SslProtocols.Tls11;
#pragma warning restore CS0618, SYSLIB0039

    [Fact]
    public async Task A_request_over_TLS_1_1_is_6390_once_per_process_start_naming_the_protocol()
    {
        using AcmeServerHarness harness = Harness(Tls11);
        using HttpClient client = harness.CreateClient();

        for (int request = 0; request < 3; request++)
        {
            using HttpResponseMessage refused = await client.GetAsync(AcmeServerHarness.BaseUrl + "/acme/directory", TestContext.Current.CancellationToken);
            Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        }

        harness.Clock.Advance(TimeSpan.FromDays(2));
        using HttpResponseMessage later = await client.GetAsync(AcmeServerHarness.BaseUrl + "/acme/directory", TestContext.Current.CancellationToken);

        AdminEvent reported = Assert.Single(harness.AdminEventSink.Of(AdminEvents.LegacyTlsNegotiated));
        Assert.Equal(AdminEventLevel.Warning, reported.Level);
        Assert.Equal("Tls11", reported.Field(AdminFieldNames.Protocol));
        Assert.Equal("LegacyTlsNegotiated", reported.Condition);
        Assert.NotEqual("-", reported.Field(AdminFieldNames.CorrelationId));
    }

    [Fact]
    public async Task A_6390_the_channel_refused_is_tried_again_on_the_next_legacy_request()
    {
        using AcmeServerHarness harness = Harness(Tls10);
        using HttpClient client = harness.CreateClient();
        harness.AdminEventSink.ThrowOnWrite = new InvalidOperationException("The channel is disabled.");

        using HttpResponseMessage first = await client.GetAsync(AcmeServerHarness.BaseUrl + "/acme/directory", TestContext.Current.CancellationToken);
        harness.AdminEventSink.ThrowOnWrite = null;
        using HttpResponseMessage second = await client.GetAsync(AcmeServerHarness.BaseUrl + "/acme/directory", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, first.StatusCode);
        Assert.Equal("Tls", Assert.Single(harness.AdminEventSink.Of(AdminEvents.LegacyTlsNegotiated)).Field(AdminFieldNames.Protocol));
    }

    [Fact]
    public async Task A_request_over_TLS_1_2_raises_nothing()
    {
        using AcmeServerHarness harness = Harness(SslProtocols.Tls12);
        using HttpClient client = harness.CreateClient();

        using HttpResponseMessage served = await client.GetAsync(AcmeServerHarness.BaseUrl + "/acme/directory", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, served.StatusCode);
        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.LegacyTlsNegotiated));
    }

    // 6391 and 6392

    private static AcmeServerHarness InDomain(params string[] deniedQueryTargets)
    {
        AcmeServerHarness harness = Harness();
        harness.HostDomain.DomainName = Domain;
        harness.DnsResolver
            .WithZone(Domain, "dc1.corp.contoso.test", IPAddress.Parse("10.10.0.10"))
            .WithZone(Domain, "dc2.corp.contoso.test", IPAddress.Parse("10.10.0.11"));

        return deniedQueryTargets.Length is 0 ? harness : harness.WithList(DeniedQueryTargets, deniedQueryTargets);
    }

    /// <summary>How many checks have asked the host's resolvers for the domain's name servers: one query each.</summary>
    private static int NameServerLookups(AcmeServerHarness harness) =>
        harness.DnsResolver.Queries.Count(query => query is { Server: null, Type: DnsRecordType.Ns, Name: Domain });

    [Fact]
    public void Query_Targets_that_exclude_the_domain_s_name_servers_at_startup_are_6391()
    {
        using AcmeServerHarness harness = InDomain("10.10.0.0/16");

        using HttpClient client = harness.CreateClient();

        AdminEvent raised = Assert.Single(harness.AdminEventSink.Of(AdminEvents.QueryTargetsExcludeDomainNameServers));
        Assert.Equal(Domain, raised.Field(AdminFieldNames.DomainName));
        Assert.Equal("dc1.corp.contoso.test dc2.corp.contoso.test", raised.Field(AdminFieldNames.NameServers));
        Assert.Equal("10.10.0.10 10.10.0.11", raised.Field(AdminFieldNames.Addresses));
    }

    [Fact]
    public void A_reload_that_excludes_the_domain_s_name_servers_raises_6391_and_one_that_admits_them_again_clears_it_with_6392()
    {
        using AcmeServerHarness harness = InDomain();
        using HttpClient client = harness.CreateClient();
        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.QueryTargetsExcludeDomainNameServers));

        harness.ReloadList(DeniedQueryTargets, "10.0.0.0/8");

        Assert.Single(harness.AdminEventSink.Of(AdminEvents.QueryTargetsExcludeDomainNameServers));

        harness.ReloadList(DeniedQueryTargets, "10.10.0.10/32");

        AdminEvent cleared = Assert.Single(harness.AdminEventSink.Of(AdminEvents.QueryTargetsIncludeDomainNameServers));
        Assert.Equal(Domain, cleared.Field(AdminFieldNames.DomainName));
    }

    [Fact]
    public async Task Reloads_that_arrive_while_a_check_is_held_lead_to_one_further_check()
    {
        using AcmeServerHarness harness = InDomain();
        using HttpClient client = harness.CreateClient();
        DomainNameServerCheck check = harness.Services.GetRequiredService<DomainNameServerCheck>();
        int atStart = NameServerLookups(harness);
        TaskCompletionSource resolving = new(TaskCreationOptions.RunContinuationsAsynchronously);
        harness.DnsResolver.WhileResolving = () => resolving.Task;
        harness.ReloadList(DeniedQueryTargets, "10.0.0.0/8");

        harness.ReloadList(DeniedQueryTargets, "10.0.0.0/8");
        harness.ReloadList(DeniedQueryTargets, "10.0.0.0/8");
        harness.ReloadList(DeniedQueryTargets, "10.0.0.0/8");
        Task joined = check.CheckAsync(TestContext.Current.CancellationToken);
        int checksWhileHeld = NameServerLookups(harness) - atStart;
        harness.DnsResolver.WhileResolving = null;
        resolving.SetResult();
        await joined;

        Assert.Equal(1, checksWhileHeld);
        Assert.Equal(2, NameServerLookups(harness) - atStart);
    }

    [Fact]
    public async Task A_request_that_joined_a_waiting_check_and_is_cancelled_stops_waiting_and_the_check_still_runs()
    {
        using AcmeServerHarness harness = InDomain();
        using HttpClient client = harness.CreateClient();
        DomainNameServerCheck check = harness.Services.GetRequiredService<DomainNameServerCheck>();
        int atStart = NameServerLookups(harness);
        TaskCompletionSource resolving = new(TaskCreationOptions.RunContinuationsAsynchronously);
        harness.DnsResolver.WhileResolving = () => resolving.Task;
        harness.ReloadList(DeniedQueryTargets, "10.0.0.0/8");
        harness.ReloadList(DeniedQueryTargets, "10.0.0.0/8");
        Task waiting = check.CheckAsync(TestContext.Current.CancellationToken);
        using CancellationTokenSource leaving = new();
        Task cancelled = check.CheckAsync(leaving.Token);

        await leaving.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => cancelled);
        harness.DnsResolver.WhileResolving = null;
        resolving.SetResult();
        await waiting;

        Assert.Equal(2, NameServerLookups(harness) - atStart);
    }

    [Fact]
    public async Task A_check_that_could_not_resolve_at_startup_is_retried_by_the_background_cycle_and_raises_6391()
    {
        using AcmeServerHarness harness = InDomain("10.10.0.0/16");
        harness.DnsResolver.ResolverFailure = new DnsQueryException(DnsQueryFailure.TimedOut, "The resolvers did not answer.");
        using HttpClient client = harness.CreateClient();
        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.QueryTargetsExcludeDomainNameServers));

        harness.DnsResolver.ResolverFailure = null;
        harness.Clock.Advance(TimeSpan.FromMinutes(5));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        Assert.Single(harness.AdminEventSink.Of(AdminEvents.QueryTargetsExcludeDomainNameServers));
    }

    [Fact]
    public void A_host_in_no_domain_is_not_checked()
    {
        using AcmeServerHarness harness = Harness().WithList(DeniedQueryTargets, "0.0.0.0/0");

        using HttpClient client = harness.CreateClient();

        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.QueryTargetsExcludeDomainNameServers));
        Assert.DoesNotContain(harness.DnsResolver.Queries, query => query.Server is null);
    }

    [Fact]
    public async Task Stopping_the_check_s_service_before_it_started_does_nothing()
    {
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();
        DomainNameServerCheckHostedService service = new(
            harness.Services,
            harness.Services.GetRequiredService<IOptionsMonitor<ValidationOptions>>(),
            harness.Services.GetRequiredService<IHostApplicationLifetime>());

        await service.StopAsync(TestContext.Current.CancellationToken);

        Assert.Empty(harness.AdminEventSink.Written);
    }

    [Fact]
    public async Task A_stopped_check_s_service_no_longer_checks_when_the_validation_settings_change()
    {
        using AcmeServerHarness harness = InDomain();
        using HttpClient client = harness.CreateClient();
        DomainNameServerCheckHostedService service = harness.Services.GetServices<IHostedService>()
            .OfType<DomainNameServerCheckHostedService>().Single();
        harness.ReloadList(DeniedQueryTargets, "10.0.0.0/8");
        int whileListening = NameServerLookups(harness);

        await service.StopAsync(TestContext.Current.CancellationToken);
        harness.ReloadList(DeniedQueryTargets, "10.10.0.10/32");

        Assert.True(whileListening > 1);
        Assert.Equal(whileListening, NameServerLookups(harness));
    }

    /// <summary>Hands every request a body whose read throws what no handler expects.</summary>
    private sealed class BreakingBodyStartupFilter : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use((context, pipeline) =>
            {
                context.Request.Body = new BreakingBody();

                return pipeline(context);
            });

            next(app);
        };
    }

    private sealed class BreakingBody : Stream
    {
        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new InvalidOperationException("a defect");

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("a defect");

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
