using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Accounts;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Accounts;

/// <summary>
/// Deactivation at the one edge the HTTP seam cannot reach: a row it writes moving on between its
/// load and its save, on another node (ADR 0005). Deactivation is not something a client can be
/// told to try again, so it is applied once more over what stands.
/// </summary>
public sealed class AccountDeactivationTests
{
    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    [Fact]
    public async Task A_deactivation_that_loses_a_race_is_applied_again_over_what_the_other_writer_left()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge queued = await client.StartHttpChallengeAsync("www.example.test", TestContext.Current.CancellationToken);
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();
        Account account = (await scope.ServiceProvider
            .GetRequiredService<AccountStore>()
            .FindByIdAsync(client.AccountId, TestContext.Current.CancellationToken))!;

        await using (AsyncServiceScope otherNode = harness.Services.CreateAsyncScope())
        {
            AccountStore theirStore = otherNode.ServiceProvider.GetRequiredService<AccountStore>();
            Account theirs = (await theirStore.FindByIdAsync(client.AccountId, TestContext.Current.CancellationToken))!;
            theirs.LastSeenAtUtc = theirs.LastSeenAtUtc.AddMinutes(1);
            await theirStore.SaveAsync(TestContext.Current.CancellationToken);
        }

        await scope.ServiceProvider
            .GetRequiredService<AccountDeactivation>()
            .DeactivateAsync(account, TestContext.Current.CancellationToken);
        Account stored = await ReadAccountAsync(harness, client.AccountId, TestContext.Current.CancellationToken);
        string authorization = await client.Http.GetStringAsync(queued.AuthorizationUrl, TestContext.Current.CancellationToken);

        Assert.Equal(AccountStatus.Deactivated, stored.Status);
        Assert.Contains("\"status\":\"deactivated\",\"expires\"", authorization);
    }

    [Fact]
    public async Task A_deactivation_that_loses_a_race_to_another_deactivation_saves_nothing_and_writes_no_second_Audit_Event()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await client.StartHttpChallengeAsync("www.example.test", TestContext.Current.CancellationToken);
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();
        Account account = (await scope.ServiceProvider
            .GetRequiredService<AccountStore>()
            .FindByIdAsync(client.AccountId, TestContext.Current.CancellationToken))!;

        await using (AsyncServiceScope otherRequest = harness.Services.CreateAsyncScope())
        {
            Account theirs = (await otherRequest.ServiceProvider
                .GetRequiredService<AccountStore>()
                .FindByIdAsync(client.AccountId, TestContext.Current.CancellationToken))!;
            await otherRequest.ServiceProvider
                .GetRequiredService<AccountDeactivation>()
                .DeactivateAsync(theirs, TestContext.Current.CancellationToken);
        }

        await scope.ServiceProvider
            .GetRequiredService<AccountDeactivation>()
            .DeactivateAsync(account, TestContext.Current.CancellationToken);

        AuditEvent deactivated = harness.AuditSink.One(AuditEvents.AccountDeactivated);
        Assert.Equal("1", deactivated.Field(AuditFieldNames.DeactivatedAuthorizations));
        Assert.Equal(AccountStatus.Deactivated, account.Status);
    }

    private static async Task<Account> ReadAccountAsync(
        AcmeServerHarness harness,
        string accountId,
        CancellationToken cancellationToken)
    {
        // Read from a scope of its own: the one the race was staged in still tracks the entity it
        // loaded, and the key is refused from here on, so the HTTP seam cannot read it either.
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();

        return (await scope.ServiceProvider.GetRequiredService<AccountStore>().FindByIdAsync(accountId, cancellationToken))!;
    }
}
