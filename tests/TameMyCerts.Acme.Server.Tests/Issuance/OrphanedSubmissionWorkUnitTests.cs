using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Ports;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Administration;
using TameMyCerts.Acme.Server.Issuance;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Issuance;

/// <summary>
/// The orphaned submission sweep at the one edge the HTTP seam cannot reach: another node failing
/// the same Order between this sweep's load and its save (ADR 0005).
/// </summary>
public sealed class OrphanedSubmissionWorkUnitTests
{
    [Fact]
    public async Task A_sweep_that_loses_the_race_for_an_Order_writes_no_Audit_Event_of_its_own()
    {
        // The node that failed the Order first wrote the Audit Event; a second one would tell the
        // operator of two lost requests where there is one.
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", "www.example.test"));
        string orderId = order.Location![(order.Location!.LastIndexOf('/') + 1)..];
        using ECDsa key = CertificateSigningRequests.NewKey();
        Order? swept = null;
        harness.CertificationAuthorityClient.WhileSubmitting = async _ =>
        {
            harness.Clock.Advance(TimeSpan.FromMinutes(5));
            await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();
            OrphanedSubmissionWorkUnit sweep = new(
                scope.ServiceProvider.GetRequiredService<OrderStore>(),
                harness.Clock,
                ActivatorUtilities.CreateInstance<FinalizationOutcomeRecorder>(
                    scope.ServiceProvider,
                    harness.Clock,
                    harness.AuditSink,
                    scope.ServiceProvider.GetRequiredService<ManualCertificateActions>(),
                    scope.ServiceProvider.GetRequiredService<CorrelationContext>(),
                    new OtherNodeFailsTheOrder(harness, orderId)));

            await sweep.RunAsync(TestContext.Current.CancellationToken);

            await using AsyncServiceScope reader = harness.Services.CreateAsyncScope();
            swept = await reader.ServiceProvider
                .GetRequiredService<OrderStore>()
                .FindByIdAsync(orderId, TestContext.Current.CancellationToken);
        };

        await client.FinalizeAsync(order, CertificateSigningRequests.WithoutSubject(key, "www.example.test"), TestContext.Current.CancellationToken);

        Assert.Equal("The other node failed it.", swept!.Error!.Detail);
        Assert.Empty(harness.AuditSink.Of(AuditEvents.SubmissionOrphaned));
    }

    [Fact]
    public async Task A_sweep_cancelled_between_two_Orders_logs_none_it_then_leaves_processing()
    {
        // The Error line tells an administrator to look for a stray request at the Certification
        // Authority. A sweep stopped after the first Order must not say so of the next one, which
        // it neither fails nor writes an Audit Event for: the next cycle reports it.
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        string[] orderIds =
        [
            await SubmittedOrderAsync(harness, client, "www.example.test"),
            await SubmittedOrderAsync(harness, client, "mail.example.test"),
        ];
        harness.Clock.Advance(Order.SubmissionTimeout + TimeSpan.FromMinutes(1));
        using CancellationTokenSource stop = new();
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();
        OrphanedSubmissionWorkUnit sweep = new(
            scope.ServiceProvider.GetRequiredService<OrderStore>(),
            harness.Clock,
            ActivatorUtilities.CreateInstance<FinalizationOutcomeRecorder>(
                scope.ServiceProvider,
                harness.Clock,
                new CancelsAfterWriting(harness.AuditSink, stop),
                scope.ServiceProvider.GetRequiredService<ManualCertificateActions>(),
                scope.ServiceProvider.GetRequiredService<CorrelationContext>(),
                scope.ServiceProvider.GetRequiredService<ILogger<OrphanedSubmissionWorkUnit>>()));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => sweep.RunAsync(stop.Token));

        await using AsyncServiceScope reader = harness.Services.CreateAsyncScope();
        AcmeDbContext database = reader.ServiceProvider.GetRequiredService<AcmeDbContext>();
        Order[] stored = [.. database.Orders.Where(order => orderIds.Contains(order.Id))];
        Order failed = Assert.Single(stored, order => order.Error is not null);
        Assert.Single(stored, order => order.Error is null && order.SubmittedAtUtc is not null);
        Assert.Equal(failed.Id, Assert.Single(harness.AuditSink.Of(AuditEvents.SubmissionOrphaned)).Field(AuditFieldNames.OrderId));
        LogCaptureEntry line = Assert.Single(harness.Log.Entries, entry => entry.Message.Contains("never completed", StringComparison.Ordinal));
        Assert.StartsWith($"Order {failed.Id} was submitted", line.Message, StringComparison.Ordinal);
    }

    /// <summary>
    /// A ready Order with the intent of its submission written, as a node that died right after
    /// writing it would leave it.
    /// </summary>
    private static async Task<string> SubmittedOrderAsync(AcmeServerHarness harness, AcmeTestClient client, string dnsName)
    {
        AcmeResponse ready = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", dnsName));
        string orderId = ready.Location![(ready.Location!.LastIndexOf('/') + 1)..];
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();
        AcmeDbContext database = scope.ServiceProvider.GetRequiredService<AcmeDbContext>();
        Order order = database.Orders.Single(candidate => candidate.Id == orderId);
        order.CertificateTemplateName = "AcmeWebServer";
        order.CertificateTemplateOid = TestOids.For("AcmeWebServer");
        order.BeginSubmission(Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(dnsName))), "CONTOSO-ISSUING-CA", harness.Clock.GetUtcNow().UtcDateTime);
        await database.SaveChangesAsync(TestContext.Current.CancellationToken);

        return orderId;
    }

    /// <summary>Writes each Audit Event through, then cancels the sweep: the moment between one Order and the next.</summary>
    private sealed class CancelsAfterWriting(IAuditSink inner, CancellationTokenSource stop) : IAuditSink
    {
        public void Write(AuditEvent auditEvent)
        {
            inner.Write(auditEvent);
            stop.Cancel();
        }
    }

    /// <summary>
    /// Fails the Order from a scope of its own while the sweep logs it: the moment between the
    /// sweep's load and its save. Synchronous, because a logger cannot wait.
    /// </summary>
    private sealed class OtherNodeFailsTheOrder(AcmeServerHarness harness, string orderId) : ILogger<OrphanedSubmissionWorkUnit>
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            using IServiceScope otherNode = harness.Services.CreateScope();
            AcmeDbContext database = otherNode.ServiceProvider.GetRequiredService<AcmeDbContext>();
            Order theirs = database.Orders.Single(candidate => candidate.Id == orderId);
            theirs.Fail(new OrderError(AcmeProblemTypes.ServerInternal, "The other node failed it."), harness.Clock.GetUtcNow().UtcDateTime);
            database.SaveChanges();
        }
    }
}
