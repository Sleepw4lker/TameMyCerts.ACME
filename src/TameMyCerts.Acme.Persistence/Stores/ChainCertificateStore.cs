using Microsoft.EntityFrameworkCore;
using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Persistence.Stores;

/// <summary>
/// Chain Certificates: issuance stores those it has not seen before, and the certificate resource
/// reads those a cached chain names (ADR 0022). Never swept: the table grows only when a
/// Certification Authority is added or renews its certificate (ADR 0021).
/// </summary>
/// <param name="database">The request's context, which reads.</param>
/// <param name="options">
/// What a context of its own is opened with for each insert, so that the insert is a statement of
/// its own and never saves, or fails, together with the changes the request's context holds.
/// </param>
public sealed class ChainCertificateStore(AcmeDbContext database, DbContextOptions<AcmeDbContext> options)
{
    /// <summary>
    /// The Chain Certificates stored under these thumbprints, in no particular order: one
    /// <c>WHERE Thumbprint IN (…)</c>. A thumbprint with no row is left out.
    /// </summary>
    // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
    public async Task<IReadOnlyList<ChainCertificate>> FindAsync(IReadOnlyCollection<byte[]> thumbprints, CancellationToken cancellationToken) =>
        await database.ChainCertificates
            .AsNoTracking()
            .Where(chainCertificate => thumbprints.Contains(chainCertificate.Thumbprint))
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

    /// <summary>
    /// Stores each of these Chain Certificates that is not stored yet, each insert a statement of
    /// its own, before the Issuance Record that names them is saved. Another node may insert the
    /// same one in between (ADR 0025); its duplicate key is success, since the thumbprint is a hash
    /// of the bytes and the row that won is identical. Returns the failure of an insert that did
    /// not leave the row behind, or null when every one is stored. A failure is never thrown: it
    /// must not cost the Issuance Record of a certificate the Certification Authority has already
    /// issued, whose cached chain is then fetched from the Certification Authority instead.
    /// </summary>
    public async Task<DbUpdateException?> AddIfAbsentAsync(IReadOnlyCollection<ChainCertificate> chainCertificates, CancellationToken cancellationToken)
    {
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        HashSet<string> stored = await StoredAsync(chainCertificates, cancellationToken).ConfigureAwait(false);
        DbUpdateException? failure = null;

        foreach (ChainCertificate chainCertificate in chainCertificates)
        {
            if (stored.Add(Convert.ToHexString(chainCertificate.Thumbprint)))
            {
                // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
                failure = await TryInsertAsync(chainCertificate, cancellationToken).ConfigureAwait(false) ?? failure;
            }
        }

        return failure;
    }

    private async Task<DbUpdateException?> TryInsertAsync(ChainCertificate chainCertificate, CancellationToken cancellationToken)
    {
        try
        {
            await using AcmeDbContext writer = new(options);
            writer.ChainCertificates.Add(ChainCertificate.Of(chainCertificate.Certificate));
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await writer.SaveChangesAsync(cancellationToken).ConfigureAwait(false);

            return null;
        }
        catch (DbUpdateException exception)
        {
            // Recovered on purpose: a duplicate key leaves the row another writer stored, which is
            // success; anything else leaves no row, and is reported rather than thrown.
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            return (await StoredAsync([chainCertificate], cancellationToken).ConfigureAwait(false)).Count is 0 ? exception : null;
        }
    }

    private async Task<HashSet<string>> StoredAsync(IReadOnlyCollection<ChainCertificate> chainCertificates, CancellationToken cancellationToken)
    {
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        IReadOnlyList<ChainCertificate> found = await FindAsync(
            [.. chainCertificates.Select(chainCertificate => chainCertificate.Thumbprint)],
            cancellationToken).ConfigureAwait(false);

        return [.. found.Select(chainCertificate => Convert.ToHexString(chainCertificate.Thumbprint))];
    }
}
