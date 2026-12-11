using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Persistence;

namespace TameMyCerts.Acme.Server.Tests.Harness;

/// <summary>
/// The durable state a request can change, written out so that two snapshots compare as strings:
/// every Account with its key and status, every Order, Authorization and Challenge with its status
/// and row version, and how many key history rows and Issuance Records there are. Nonces are left
/// out, since every request spends or issues one, and so is when an Account was last seen, which
/// a verified signature updates by design.
/// </summary>
public static class DatabaseState
{
    public static async Task<string> OfAsync(AcmeServerHarness harness, CancellationToken cancellationToken)
    {
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();
        AcmeDbContext database = scope.ServiceProvider.GetRequiredService<AcmeDbContext>();

        IEnumerable<string> rows =
        [
            .. (await database.Accounts.AsNoTracking().ToListAsync(cancellationToken))
                .Select(account => $"account {account.Id} {account.Status} {account.Thumbprint} {account.Version}"),
            .. (await database.Orders.AsNoTracking().ToListAsync(cancellationToken))
                .Select(order => $"order {order.Id} {order.Status} {order.Version}"),
            .. (await database.Authorizations.AsNoTracking().ToListAsync(cancellationToken))
                .Select(authorization => $"authorization {authorization.Id} {authorization.Status} {authorization.Version}"),
            .. (await database.Challenges.AsNoTracking().ToListAsync(cancellationToken))
                .Select(challenge => $"challenge {challenge.Id} {challenge.Status} {challenge.Version}"),
            $"key history {await database.AccountKeyHistory.CountAsync(cancellationToken)}",
            $"issuance records {await database.IssuanceRecords.CountAsync(cancellationToken)}",
        ];

        return string.Join("\n", rows.Order(StringComparer.Ordinal));
    }
}
