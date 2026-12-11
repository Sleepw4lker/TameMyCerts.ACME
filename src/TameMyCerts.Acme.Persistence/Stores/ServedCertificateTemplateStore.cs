using Microsoft.EntityFrameworkCore;
using TameMyCerts.Acme.Domain.Directory;

namespace TameMyCerts.Acme.Persistence.Stores;

/// <summary>
/// The Published Templates seen Servable at least once (<see cref="ServedCertificateTemplate"/>):
/// the background cycle reads them all and records those it sees Servable for the first time, so
/// that Admin Event 6110 is written after a restart, and by every node of a farm, for a template
/// any of them served.
/// </summary>
/// <param name="database">The cycle's context, which reads.</param>
/// <param name="options">
/// What a context of its own is opened with for each insert, so that one that another node made
/// first fails alone and leaves the others to go in.
/// </param>
public sealed class ServedCertificateTemplateStore(AcmeDbContext database, DbContextOptions<AcmeDbContext> options)
{
    /// <summary>Every Published Template recorded as served, in no particular order.</summary>
    // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
    public async Task<IReadOnlyList<ServedCertificateTemplate>> AllAsync(CancellationToken cancellationToken) =>
        await database.ServedCertificateTemplates
            .AsNoTracking()
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

    /// <summary>
    /// Records each of these as served, each insert a statement of its own. Another node may record
    /// the same one in between (ADR 0025); its duplicate key is success, since the row that won is
    /// identical. Any other failure is thrown, once every other insert has been tried.
    /// </summary>
    public async Task AddAsync(IReadOnlyCollection<ServedCertificateTemplate> served, CancellationToken cancellationToken)
    {
        DbUpdateException? failure = null;

        foreach (ServedCertificateTemplate template in served)
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            failure = await TryInsertAsync(template, cancellationToken).ConfigureAwait(false) ?? failure;
        }

        if (failure is not null)
        {
            throw failure;
        }
    }

    private async Task<DbUpdateException?> TryInsertAsync(ServedCertificateTemplate template, CancellationToken cancellationToken)
    {
        try
        {
            await using AcmeDbContext writer = new(options);
            writer.ServedCertificateTemplates.Add(template);
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await writer.SaveChangesAsync(cancellationToken).ConfigureAwait(false);

            return null;
        }
        catch (DbUpdateException exception)
        {
            // Recovered on purpose: a duplicate key leaves the row another node recorded, which is
            // success; anything else leaves no row, and is handed back.
            await using AcmeDbContext reader = new(options);
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            bool recorded = await reader.ServedCertificateTemplates
                .AnyAsync(
                    row => row.CertificationAuthorityName == template.CertificationAuthorityName
                        && row.CertificateTemplateOid == template.CertificateTemplateOid,
                    cancellationToken)
                .ConfigureAwait(false);

            return recorded ? null : exception;
        }
    }
}
