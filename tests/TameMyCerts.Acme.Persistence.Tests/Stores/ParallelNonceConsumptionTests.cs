using Microsoft.EntityFrameworkCore;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Persistence.Tests.Stores;

/// <summary>
/// One nonce, consumed by several requests at the same moment, each through a context and a
/// connection of its own: exactly one of them may have it (RFC 8555 §6.5). The conditional delete
/// is what decides, so the database lets exactly one delete find the row. SQL Server tier only
/// (<see cref="AllAtOnce"/>).
/// </summary>
public sealed class ParallelNonceConsumptionTests : IDisposable
{
    private readonly TestDatabase _database = new();

    public void Dispose() => _database.Dispose();

    [Fact]
    public async Task Of_parallel_consumptions_of_one_nonce_exactly_one_succeeds()
    {
        AllAtOnce.RequireSqlServer();
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        string nonce;
        await using (AcmeDbContext issuing = _database.NewContext())
        {
            nonce = await new NonceStore(issuing, _database.Clock).IssueAsync(cancellationToken);
        }

        AcmeDbContext[] contexts = [.. Enumerable.Range(0, AllAtOnce.Copies).Select(_ => _database.NewContext())];

        try
        {
            // Connected before the barrier, so that the copies meet at the delete, not at the login.
            foreach (AcmeDbContext context in contexts)
            {
                await context.Database.OpenConnectionAsync(cancellationToken);
            }

            bool[] consumed = await AllAtOnce.RunAsync(
                AllAtOnce.Copies,
                copy => new NonceStore(contexts[copy], _database.Clock).ConsumeAsync(nonce, cancellationToken));

            Assert.Single(consumed, used => used);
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
