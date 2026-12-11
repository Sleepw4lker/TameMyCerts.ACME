using Microsoft.EntityFrameworkCore;
using TameMyCerts.Acme.Domain.Ports;

namespace TameMyCerts.Acme.Persistence.Stores;

/// <summary>
/// Reads the Account Key History. It is written by <see cref="AccountStore"/>, in the same save as
/// the registration or key change it records, so that the two can never disagree.
/// </summary>
public sealed class AccountKeyHistoryStore(AcmeDbContext database) : IAccountKeyHistory
{
    /// <inheritdoc/>
    // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
    public async Task<IReadOnlyList<string>> DistinctThumbprintsAsync(
        string accountId,
        CancellationToken cancellationToken) =>
        await database.AccountKeyHistory
            .AsNoTracking()
            .Where(entry => entry.AccountId == accountId)
            .Select(entry => entry.Thumbprint)
            .Distinct()
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);
}
