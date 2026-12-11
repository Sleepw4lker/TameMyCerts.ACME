using System.Net;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Accounts;
using TameMyCerts.Acme.Server.Protocol.Jws;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Accounts;

/// <summary>
/// Key rollover at the one edge the HTTP seam cannot reach: the row moving on between the
/// rollover's lookup and its save, on another node (ADR 0005). The request is arranged the way
/// the endpoint would have verified it, against an Account loaded before the other writer acted.
/// </summary>
public sealed class AccountKeyRolloverTests
{
    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    [Fact]
    public async Task A_new_key_registered_as_another_Account_meanwhile_is_the_conflict_the_lookup_would_have_found()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using var newKey = AcmeSigningKey.Es256();
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();
        (AccountKeyRollover rollover, VerifiedJws request) = await ArrangeAsync(scope, client, newKey);

        using AcmeTestClient other = new(harness, newKey);
        await other.RegisterAsync(TestContext.Current.CancellationToken);
        AccountKeyRolloverResult result = await rollover.RollAsync(request, AcmeTestClient.KeyChangeUrl, TestContext.Current.CancellationToken);
        AcmeResponse stillOldKey = await client.PostAsync(client.AccountUrl!, "", TestContext.Current.CancellationToken);

        Assert.False(result.IsRolled);
        Assert.Equal(409, result.Problem.Status);
        Assert.Equal(other.AccountUrl, result.ConflictingAccountUrl);
        Assert.Equal(HttpStatusCode.OK, stillOldKey.StatusCode);
    }

    [Fact]
    public async Task The_same_rollover_already_done_meanwhile_is_done()
    {
        // A client that timed out and sent the rollover again lands here: the Account already is
        // the new key, which is what it asked for.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using var newKey = AcmeSigningKey.Es256();
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();
        (AccountKeyRollover rollover, VerifiedJws request) = await ArrangeAsync(scope, client, newKey);

        AcmeResponse first = await client.RollKeyAsync(newKey, TestContext.Current.CancellationToken);
        AccountKeyRolloverResult result = await rollover.RollAsync(request, AcmeTestClient.KeyChangeUrl, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        Assert.True(result.IsRolled);
        Assert.Equal(request.Account!.Id, result.Account.Id);
    }

    [Fact]
    public async Task An_Account_changed_meanwhile_in_any_other_way_is_told_to_try_again()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using var newKey = AcmeSigningKey.Es256();
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();
        (AccountKeyRollover rollover, VerifiedJws request) = await ArrangeAsync(scope, client, newKey);

        await using (AsyncServiceScope otherNode = harness.Services.CreateAsyncScope())
        {
            AccountStore theirStore = otherNode.ServiceProvider.GetRequiredService<AccountStore>();
            Account theirs = (await theirStore.FindByIdAsync(client.AccountId, TestContext.Current.CancellationToken))!;
            theirs.LastSeenAtUtc = theirs.LastSeenAtUtc.AddMinutes(1);
            await theirStore.SaveAsync(TestContext.Current.CancellationToken);
        }

        AccountKeyRolloverResult result = await rollover.RollAsync(request, AcmeTestClient.KeyChangeUrl, TestContext.Current.CancellationToken);
        AcmeResponse retried = await client.RollKeyAsync(newKey, TestContext.Current.CancellationToken);

        Assert.False(result.IsRolled);
        Assert.Equal(409, result.Problem.Status);
        Assert.Null(result.ConflictingAccountUrl);
        Assert.Equal(
            "The Account was changed by another request while this one was being handled. Try again.",
            result.Problem.Detail);
        Assert.Equal(HttpStatusCode.OK, retried.StatusCode);
    }

    /// <summary>
    /// The rollover as the endpoint would hand it over: the Account loaded in this scope, and the
    /// verified outer request carrying the inner JWS the new key signed.
    /// </summary>
    private static async Task<(AccountKeyRollover Rollover, VerifiedJws Request)> ArrangeAsync(
        AsyncServiceScope scope,
        AcmeTestClient client,
        AcmeSigningKey newKey)
    {
        Account account = (await scope.ServiceProvider
            .GetRequiredService<AccountStore>()
            .FindByIdAsync(client.AccountId, TestContext.Current.CancellationToken))!;
        using var oldKey = JsonDocument.Parse(client.Key.Jwk);
        string inner = new JwsRequestBuilder(newKey)
        {
            Url = AcmeTestClient.KeyChangeUrl,
            JwkJson = newKey.Jwk,
            Payload = $$"""{"account":"{{client.AccountUrl}}","oldKey":{{client.Key.Jwk}}}""",
        }.BuildJson();

        return (
            scope.ServiceProvider.GetRequiredService<AccountKeyRollover>(),
            new VerifiedJws(AccountKey.Parse(oldKey.RootElement).Key!, account, inner));
    }
}
