using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Server.Middleware;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// One correlation identifier per request, reusing the framework's own, and one per background
/// work item, minted — carried in every Audit Event so that it can be read with the Diagnostic
/// Log lines written alongside.
/// </summary>
public sealed class CorrelationTests
{
    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer"));

    [Fact]
    public async Task Each_request_carries_the_frameworks_request_identifier_and_no_two_requests_share_one()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient first = new(harness);
        using AcmeTestClient second = new(harness);

        await first.RegisterAsync(TestContext.Current.CancellationToken);
        await second.RegisterAsync(TestContext.Current.CancellationToken);

        IReadOnlyList<AuditEvent> created = harness.AuditSink.Of(AuditEvents.AccountCreated);
        Assert.Equal(2, created.Count);
        Assert.All(created, auditEvent => Assert.Matches("^[0-9A-Za-z:]{8,}$", auditEvent.Field(AuditFieldNames.CorrelationId)));
        Assert.NotEqual(created[0].Field(AuditFieldNames.CorrelationId), created[1].Field(AuditFieldNames.CorrelationId));
    }

    [Fact]
    public async Task The_correlation_identifier_of_a_request_is_the_frameworks_own_and_ends_with_the_request()
    {
        // The unhandled-failure answer and the legacy TLS Admin Event read the framework's identifier
        // directly, so the Audit Events have to carry that one and no other.
        CorrelationContext correlation = new(NullLogger<CorrelationContext>.Instance);
        string? seen = null;
        CorrelationMiddleware middleware = new(_ =>
        {
            seen = correlation.Current;

            return Task.CompletedTask;
        });
        DefaultHttpContext context = new() { TraceIdentifier = "0HNTEST:00000009" };

        await middleware.InvokeAsync(context, correlation);

        Assert.Equal("0HNTEST:00000009", seen);
        Assert.Equal(CorrelationContext.None, correlation.Current);
    }

    [Fact]
    public async Task Each_background_work_item_carries_an_identifier_of_its_own()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:Database:SizeLimitBytes", "1000");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        harness.ActiveDirectory.Replace(new CertificateTemplateSpec("AcmeWebServer") { IsOfflineTemplate = false });
        harness.DatabaseSize.UsedBytes = 1000;
        harness.Clock.Advance(TimeSpan.FromMinutes(5));

        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        string discovery = harness.AuditSink.One(AuditEvents.PublishedTemplateNotServable).Field(AuditFieldNames.CorrelationId)!;
        string capacity = harness.AuditSink.One(AuditEvents.DatabaseCapacityFull).Field(AuditFieldNames.CorrelationId)!;
        Assert.Matches("^[0-9a-f]{16}$", discovery);
        Assert.Matches("^[0-9a-f]{16}$", capacity);
        Assert.NotEqual(discovery, capacity);
    }

    [Fact]
    public void The_ACME_Servers_own_moments_are_named()
    {
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();

        Assert.Equal("startup", harness.AuditSink.One(AuditEvents.ServiceStarted).Field(AuditFieldNames.CorrelationId));
        Assert.Equal("startup", harness.AuditSink.One(AuditEvents.PublishedTemplateServable).Field(AuditFieldNames.CorrelationId));
    }
}
