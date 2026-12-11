using System.Net;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// Dormant Accounts (ADR 0021), as a client and an auditor observe them: an Account whose key
/// has signed nothing for the dormancy period, and that holds nothing, is deleted, once, with an
/// Audit Event; a request that verified keeps it.
/// </summary>
public sealed class DormantAccountTests
{
    private static readonly TimeSpan s_dormancy = TimeSpan.FromDays(730);

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    private static async Task<DateTime> LastSeenAsync(AcmeServerHarness harness, string accountId)
    {
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();

        return await scope.ServiceProvider.GetRequiredService<AcmeDbContext>().Accounts
            .Where(account => account.Id == accountId)
            .Select(account => account.LastSeenAtUtc)
            .SingleAsync(TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task An_Account_silent_for_the_dormancy_period_is_deleted_audited_and_its_URL_is_never_served_again()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(
            TestContext.Current.CancellationToken,
            """{"termsOfServiceAgreed":true}""");
        DateTime registered = harness.Clock.GetUtcNow().UtcDateTime;

        harness.Clock.Advance(s_dormancy);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse stillThere = await client.PostAsync(client.AccountUrl!, "", TestContext.Current.CancellationToken);
        Assert.Empty(harness.AuditSink.Of(AuditEvents.DormantAccountDeleted));

        // That request was a sign of life: the clock starts again from it.
        harness.Clock.Advance(s_dormancy + TimeSpan.FromSeconds(1));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse gone = await client.PostAsync(client.AccountUrl!, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, stillThere.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, gone.StatusCode);
        Assert.Contains("accountDoesNotExist", gone.Body);
        AuditEvent deleted = harness.AuditSink.One(AuditEvents.DormantAccountDeleted);
        Assert.Equal(client.Key.Thumbprint, deleted.Field(AuditFieldNames.AccountThumbprint));
        Assert.Equal(client.AccountId, deleted.Field(AuditFieldNames.AccountId));
        Assert.Equal("Deleted", deleted.Field(AuditFieldNames.Outcome));
        Assert.Equal("", deleted.Field(AuditFieldNames.CertificationAuthority));
        Assert.Equal(AuditEvents.Timestamp(registered), deleted.Field(AuditFieldNames.CreatedAt));
        Assert.Equal(AuditEvents.Timestamp(registered + s_dormancy), deleted.Field(AuditFieldNames.LastSeenAt));
        Assert.NotEqual(CorrelationContext.None, deleted.Field(AuditFieldNames.CorrelationId));
    }

    [Fact]
    public async Task A_key_registered_again_after_the_deletion_is_a_new_Account()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        string before = client.AccountId;

        harness.Clock.Advance(s_dormancy + TimeSpan.FromSeconds(1));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        client.AccountUrl = null;
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        Assert.NotEqual(before, client.AccountId);
    }

    [Fact]
    public async Task Requests_nobody_signed_do_not_keep_an_Account()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        harness.Clock.Advance(s_dormancy - TimeSpan.FromDays(1));
        AcmeResponse directory = await client.GetAsync(AcmeTestClient.DirectoryUrl, TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromDays(1) + TimeSpan.FromSeconds(1));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, directory.StatusCode);
        Assert.Equal(client.AccountId, harness.AuditSink.One(AuditEvents.DormantAccountDeleted).Field(AuditFieldNames.AccountId));
    }

    [Fact]
    public async Task A_signed_request_is_written_at_most_once_a_day()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        DateTime registered = harness.Clock.GetUtcNow().UtcDateTime;

        harness.Clock.Advance(TimeSpan.FromHours(23));
        await client.PostAsync(client.AccountUrl!, "", TestContext.Current.CancellationToken);
        DateTime withinTheDay = await LastSeenAsync(harness, client.AccountId);
        harness.Clock.Advance(TimeSpan.FromHours(2));
        await client.PostAsync(client.AccountUrl!, "", TestContext.Current.CancellationToken);
        DateTime afterTheDay = await LastSeenAsync(harness, client.AccountId);

        Assert.Equal(registered, withinTheDay);
        Assert.Equal(harness.Clock.GetUtcNow().UtcDateTime, afterTheDay);
    }

    [Fact]
    public async Task A_deactivated_Account_counts_as_seen_when_its_key_signs_and_is_deleted_by_the_same_rule()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await client.PostAsync(client.AccountUrl!, """{"status":"deactivated"}""", TestContext.Current.CancellationToken);

        harness.Clock.Advance(TimeSpan.FromDays(3));
        AcmeResponse refused = await client.PostAsync(client.AccountUrl!, "", TestContext.Current.CancellationToken);
        DateTime seen = await LastSeenAsync(harness, client.AccountId);
        harness.Clock.Advance(s_dormancy + TimeSpan.FromSeconds(1));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Equal(harness.Clock.GetUtcNow().UtcDateTime - s_dormancy - TimeSpan.FromSeconds(1), seen);
        Assert.Equal(client.AccountId, harness.AuditSink.One(AuditEvents.DormantAccountDeleted).Field(AuditFieldNames.AccountId));
    }

    [Fact]
    public async Task A_forged_request_does_not_count_as_a_sign_of_life()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        DateTime registered = harness.Clock.GetUtcNow().UtcDateTime;
        using AcmeTestClient forger = client.WithKey(harness, AcmeSigningKey.Es256());

        harness.Clock.Advance(TimeSpan.FromDays(3));
        AcmeResponse forged = await forger.PostAsync(client.AccountUrl!, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, forged.StatusCode);
        Assert.Equal(registered, await LastSeenAsync(harness, client.AccountId));
    }

    [Fact]
    public async Task A_dormancy_period_below_the_minimum_keeps_the_previous_value_in_force_on_a_reload()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        harness.ReloadConfiguration("Acme:Retention:AccountDormancy", "1.00:00:00");
        harness.Clock.Advance(TimeSpan.FromDays(30));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        Assert.Empty(harness.AuditSink.Of(AuditEvents.DormantAccountDeleted));
    }

    [Fact]
    public async Task A_dormancy_period_set_in_the_settings_file_is_the_one_in_force()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:Retention:AccountDormancy", "100.00:00:00");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        harness.Clock.Advance(TimeSpan.FromDays(100) - TimeSpan.FromSeconds(1));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        Assert.Empty(harness.AuditSink.Of(AuditEvents.DormantAccountDeleted));
        harness.Clock.Advance(TimeSpan.FromSeconds(2));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        Assert.Single(harness.AuditSink.Of(AuditEvents.DormantAccountDeleted));
    }
}
