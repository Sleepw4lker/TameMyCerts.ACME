using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Server.Health;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Health;

/// <summary>
/// An expired HTTPS certificate refuses every client and cannot be renewed by autoenrollment, so the
/// ACME Server reads its own binding once an hour and writes Admin Event 6531 within 30 days of the
/// expiry, 6533 once it has expired, 6532 once a certificate with more time left is bound (ADR 0009).
/// </summary>
public sealed class HttpsCertificateAdminEventTests
{
    private static HttpsCertificateWorkUnit Unit(AcmeServerHarness harness) =>
        harness.Services.GetServices<IBackgroundWorkUnit>().OfType<HttpsCertificateWorkUnit>().Single();

    [Fact]
    public async Task A_certificate_within_30_days_of_its_expiry_is_reported_until_a_later_one_is_bound()
    {
        using AcmeServerHarness harness = new();
        harness.HttpsBinding.Certificate = new HttpsCertificate("OLDHTTPS", new DateTime(2026, 3, 31, 12, 0, 0, DateTimeKind.Utc));

        Assert.Equal(BackgroundWorkUnitRun.Ran, await Unit(harness).RunAsync(TestContext.Current.CancellationToken));

        AdminEvent expiring = Assert.Single(harness.AdminEventSink.Written);
        Assert.Equal(AdminEvents.HttpsCertificateExpiring.Id, expiring.Id);
        Assert.Equal(HttpsCertificateWorkUnit.Condition + "acme.example.test/OLDHTTPS", expiring.Condition);
        Assert.Equal("2026-03-01T12:00:00Z", expiring.Field(AdminFieldNames.Since));
        Assert.Equal("acme.example.test", expiring.Field(AdminFieldNames.HostName));
        Assert.Equal("OLDHTTPS", expiring.Field(AdminFieldNames.HttpsCertificateThumbprint));
        Assert.Equal("2026-03-31T12:00:00Z", expiring.Field(AdminFieldNames.NotAfter));
        Assert.Equal(new Uri(AcmeServerHarness.BaseUrl), Assert.Single(harness.HttpsBinding.Reads));

        harness.HttpsBinding.Certificate = new HttpsCertificate("NEWHTTPS", new DateTime(2027, 3, 31, 12, 0, 0, DateTimeKind.Utc));
        harness.Clock.Advance(HttpsCertificateWorkUnit.Interval - TimeSpan.FromSeconds(1));
        Assert.Equal(BackgroundWorkUnitRun.NotDue, await Unit(harness).RunAsync(TestContext.Current.CancellationToken));

        harness.Clock.Advance(TimeSpan.FromSeconds(1));
        await Unit(harness).RunAsync(TestContext.Current.CancellationToken);

        AdminEvent renewed = harness.AdminEventSink.Written[^1];
        Assert.Equal(AdminEvents.HttpsCertificateRenewed.Id, renewed.Id);
        Assert.Equal("NEWHTTPS", renewed.Field(AdminFieldNames.HttpsCertificateThumbprint));
        Assert.Equal("2027-03-31T12:00:00Z", renewed.Field(AdminFieldNames.NotAfter));
        Assert.Equal("2026-03-01T12:00:00Z", renewed.Field(AdminFieldNames.Since));
        Assert.Equal(2, harness.AdminEventSink.Written.Count);
    }

    [Fact]
    public async Task A_certificate_that_expires_is_escalated_to_an_Error_at_once_and_cleared_by_a_later_one()
    {
        using AcmeServerHarness harness = new();
        harness.HttpsBinding.Certificate = new HttpsCertificate("OLDHTTPS", new DateTime(2026, 3, 1, 13, 0, 0, DateTimeKind.Utc));

        await Unit(harness).RunAsync(TestContext.Current.CancellationToken);

        AdminEvent expiring = Assert.Single(harness.AdminEventSink.Written);
        Assert.Equal(AdminEvents.HttpsCertificateExpiring.Id, expiring.Id);

        // The next read is at the very moment of NotAfter: expired, and written at once, not a day later.
        harness.Clock.Advance(HttpsCertificateWorkUnit.Interval);
        await Unit(harness).RunAsync(TestContext.Current.CancellationToken);

        AdminEvent expired = harness.AdminEventSink.Written[^1];
        Assert.Equal(AdminEvents.HttpsCertificateExpired.Id, expired.Id);
        Assert.Equal(AdminEventLevel.Error, AdminEvents.HttpsCertificateExpired.Level);
        Assert.Equal(expiring.Condition, expired.Condition);
        Assert.Equal(expiring.Field(AdminFieldNames.Since), expired.Field(AdminFieldNames.Since));
        Assert.Equal("acme.example.test", expired.Field(AdminFieldNames.HostName));
        Assert.Equal("OLDHTTPS", expired.Field(AdminFieldNames.HttpsCertificateThumbprint));
        Assert.Equal("2026-03-01T13:00:00Z", expired.Field(AdminFieldNames.NotAfter));

        harness.HttpsBinding.Certificate = new HttpsCertificate("NEWHTTPS", new DateTime(2027, 3, 1, 12, 0, 0, DateTimeKind.Utc));
        harness.Clock.Advance(HttpsCertificateWorkUnit.Interval);
        await Unit(harness).RunAsync(TestContext.Current.CancellationToken);

        AdminEvent renewed = harness.AdminEventSink.Written[^1];
        Assert.Equal(AdminEvents.HttpsCertificateRenewed.Id, renewed.Id);
        Assert.Equal(expiring.Condition, renewed.Condition);
        Assert.Equal(expiring.Field(AdminFieldNames.Since), renewed.Field(AdminFieldNames.Since));
        Assert.Equal(3, harness.AdminEventSink.Written.Count);
    }

    [Fact]
    public async Task A_certificate_replaced_by_one_that_also_expires_within_30_days_is_written_with_the_new_thumbprint()
    {
        using AcmeServerHarness harness = new();
        harness.HttpsBinding.Certificate = new HttpsCertificate("OLDHTTPS", new DateTime(2026, 3, 20, 12, 0, 0, DateTimeKind.Utc));
        await Unit(harness).RunAsync(TestContext.Current.CancellationToken);
        AdminEvent oldExpiring = Assert.Single(harness.AdminEventSink.Written);

        // The renewal bound a certificate that is itself within 30 days of its expiry.
        harness.HttpsBinding.Certificate = new HttpsCertificate("NEWHTTPS", new DateTime(2026, 3, 25, 12, 0, 0, DateTimeKind.Utc));
        harness.Clock.Advance(HttpsCertificateWorkUnit.Interval);
        await Unit(harness).RunAsync(TestContext.Current.CancellationToken);

        Assert.Equal(
            [AdminEvents.HttpsCertificateExpiring.Id, AdminEvents.HttpsCertificateRenewed.Id, AdminEvents.HttpsCertificateExpiring.Id],
            harness.AdminEventSink.Written.Select(written => written.Id));
        AdminEvent oldCleared = harness.AdminEventSink.Written[1];
        Assert.Equal(oldExpiring.Condition, oldCleared.Condition);
        Assert.Equal(oldExpiring.Field(AdminFieldNames.Since), oldCleared.Field(AdminFieldNames.Since));
        Assert.Equal("NEWHTTPS", oldCleared.Field(AdminFieldNames.HttpsCertificateThumbprint));

        AdminEvent newExpiring = harness.AdminEventSink.Written[2];
        Assert.NotEqual(oldExpiring.Condition, newExpiring.Condition);
        Assert.Equal("NEWHTTPS", newExpiring.Field(AdminFieldNames.HttpsCertificateThumbprint));
        Assert.Equal("2026-03-25T12:00:00Z", newExpiring.Field(AdminFieldNames.NotAfter));
        Assert.Equal("2026-02-23T12:00:00Z", newExpiring.Field(AdminFieldNames.Since));

        // Still bound an hour later: nothing new. Then one with more time left clears it with its own Since.
        harness.Clock.Advance(HttpsCertificateWorkUnit.Interval);
        await Unit(harness).RunAsync(TestContext.Current.CancellationToken);
        Assert.Equal(3, harness.AdminEventSink.Written.Count);

        harness.HttpsBinding.Certificate = new HttpsCertificate("LATERHTTPS", new DateTime(2027, 3, 1, 12, 0, 0, DateTimeKind.Utc));
        harness.Clock.Advance(HttpsCertificateWorkUnit.Interval);
        await Unit(harness).RunAsync(TestContext.Current.CancellationToken);

        AdminEvent renewed = harness.AdminEventSink.Written[^1];
        Assert.Equal(4, harness.AdminEventSink.Written.Count);
        Assert.Equal(AdminEvents.HttpsCertificateRenewed.Id, renewed.Id);
        Assert.Equal(newExpiring.Condition, renewed.Condition);
        Assert.Equal("2026-02-23T12:00:00Z", renewed.Field(AdminFieldNames.Since));
        Assert.Equal("LATERHTTPS", renewed.Field(AdminFieldNames.HttpsCertificateThumbprint));
    }

    [Fact]
    public async Task The_same_certificate_leaving_the_30_days_with_the_clock_set_back_clears_the_condition()
    {
        using AcmeServerHarness harness = new();
        harness.HttpsBinding.Certificate = new HttpsCertificate("HTTPS", new DateTime(2026, 3, 20, 12, 0, 0, DateTimeKind.Utc));
        await Unit(harness).RunAsync(TestContext.Current.CancellationToken);
        AdminEvent expiring = Assert.Single(harness.AdminEventSink.Written);

        // The clock is set back, by a snapshot restore or by hand: the certificate has 47 days left,
        // and the binding is read at once rather than once the clock has caught up.
        harness.Clock.AdjustTime(new DateTimeOffset(2026, 2, 1, 12, 0, 0, TimeSpan.Zero));
        Assert.Equal(BackgroundWorkUnitRun.Ran, await Unit(harness).RunAsync(TestContext.Current.CancellationToken));

        AdminEvent cleared = harness.AdminEventSink.Written[^1];
        Assert.Equal(2, harness.AdminEventSink.Written.Count);
        Assert.Equal(AdminEvents.HttpsCertificateRenewed.Id, cleared.Id);
        Assert.Equal(expiring.Condition, cleared.Condition);
        Assert.Equal(expiring.Field(AdminFieldNames.Since), cleared.Field(AdminFieldNames.Since));
        Assert.Equal("HTTPS", cleared.Field(AdminFieldNames.HttpsCertificateThumbprint));
        Assert.Equal("2026-03-20T12:00:00Z", cleared.Field(AdminFieldNames.NotAfter));
    }

    [Fact]
    public async Task A_certificate_already_expired_at_the_first_read_is_an_Error()
    {
        using AcmeServerHarness harness = new();
        harness.HttpsBinding.Certificate = new HttpsCertificate("HTTPS", new DateTime(2026, 2, 1, 12, 0, 0, DateTimeKind.Utc));

        await Unit(harness).RunAsync(TestContext.Current.CancellationToken);

        AdminEvent expired = Assert.Single(harness.AdminEventSink.Written);
        Assert.Equal(AdminEvents.HttpsCertificateExpired.Id, expired.Id);
        Assert.Equal("2026-01-02T12:00:00Z", expired.Field(AdminFieldNames.Since));
    }

    [Fact]
    public async Task A_certificate_with_more_than_30_days_left_is_no_condition()
    {
        using AcmeServerHarness harness = new();
        harness.HttpsBinding.Certificate = new HttpsCertificate("HTTPS", new DateTime(2026, 3, 31, 12, 0, 1, DateTimeKind.Utc));

        await Unit(harness).RunAsync(TestContext.Current.CancellationToken);

        Assert.Empty(harness.AdminEventSink.Written);
    }

    [Fact]
    public async Task A_binding_that_cannot_be_read_fails_the_unit()
    {
        using AcmeServerHarness harness = new();
        harness.HttpsBinding.Failure = new IOException("No connection could be made because the target machine actively refused it.");

        await Assert.ThrowsAsync<IOException>(() => Unit(harness).RunAsync(TestContext.Current.CancellationToken));

        Assert.Empty(harness.AdminEventSink.Written);
    }
}
