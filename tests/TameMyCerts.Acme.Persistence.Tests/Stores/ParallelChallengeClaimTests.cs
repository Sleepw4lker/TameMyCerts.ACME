using Microsoft.EntityFrameworkCore;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Persistence.Tests.Stores;

/// <summary>
/// One due Challenge, claimed by several farm nodes at the same moment, each through a context and
/// a connection of its own: exactly one of them may attempt it (ADR 0005). The conditional update
/// is what decides, so the database lets exactly one claim find the row unclaimed. SQL Server tier
/// only (<see cref="AllAtOnce"/>).
/// </summary>
public sealed class ParallelChallengeClaimTests : IDisposable
{
    private readonly TestDatabase _database = new();

    public void Dispose() => _database.Dispose();

    [Fact]
    public async Task Of_parallel_claims_of_one_due_Challenge_exactly_one_wins()
    {
        AllAtOnce.RequireSqlServer();
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;
        await using (AcmeDbContext writer = _database.NewContext())
        {
            writer.Accounts.Add(new Account { Id = "account-1", Thumbprint = TestHashes.Base64Url("thumbprint-1"), PublicKey = "{}", CreatedAtUtc = now, LastSeenAtUtc = now });
            writer.Authorizations.Add(new Authorization
            {
                CreatedAtUtc = now,
                Id = "authorization-1",
                AccountId = "account-1",
                IdentifierType = IdentifierType.Dns,
                IdentifierValue = "host.example.test",
                ExpiresAtUtc = now + Authorization.PendingLifetime,
                Challenges =
                [
                    new Challenge
                    {
                        CreatedAtUtc = now,
                        Id = "challenge-1",
                        AuthorizationId = "authorization-1",
                        Type = "http-01",
                        Token = Challenge.NewToken(),
                        Status = ChallengeStatus.Processing,
                        NextAttemptAtUtc = now,
                    },
                ],
            });
            await writer.SaveChangesAsync(cancellationToken);
        }

        AcmeDbContext[] contexts = [.. Enumerable.Range(0, AllAtOnce.Copies).Select(_ => _database.NewContext())];

        try
        {
            // Connected before the barrier, so that the copies meet at the update, not at the login.
            foreach (AcmeDbContext context in contexts)
            {
                await context.Database.OpenConnectionAsync(cancellationToken);
            }

            bool[] claimed = await AllAtOnce.RunAsync(
                AllAtOnce.Copies,
                copy => new ChallengeStore(contexts[copy]).ClaimAsync("challenge-1", now, now + TimeSpan.FromMinutes(2), cancellationToken));

            Assert.Single(claimed, won => won);
        }
        finally
        {
            foreach (AcmeDbContext context in contexts)
            {
                await context.DisposeAsync();
            }
        }
    }
}
