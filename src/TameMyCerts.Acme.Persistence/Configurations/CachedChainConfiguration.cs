using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Persistence.Configurations;

/// <summary>
/// A cached chain (ADR 0022), in a table of its own beside the Issuance Records: one row per
/// certificate whose chain is still cached, keyed by its Issuance Record's identifier and deleted
/// whole by the cache sweep.
/// </summary>
public sealed class CachedChainConfiguration : IEntityTypeConfiguration<CachedChain>
{
    /// <inheritdoc/>
    public void Configure(EntityTypeBuilder<CachedChain> builder)
    {
        // Stryker disable once Statement : the table is named after its DbSet by convention already
        builder.ToTable("CachedChains");
        builder.HasKey(cachedChain => cachedChain.IssuanceRecordId).IsClustered(false);

        // Clustered on when the chain falls due, which is the order the cache sweep deletes in, so
        // that the rows it takes are the first pages of the table and those pages empty as a whole
        // (ADR 0022). With one configured lifetime it is also the order the rows are written in.
        builder.HasIndex(cachedChain => cachedChain.CachedUntilUtc).IsClustered();

        builder.Property(cachedChain => cachedChain.IssuanceRecordId).IsOpaqueIdentifier();

        // Deleted with its Issuance Record, by the database: the retention sweep deletes records
        // in batches without loading them, and a chain still cached then goes with its record.
        builder.HasOne<IssuanceRecord>()
            .WithOne()
            .HasForeignKey<CachedChain>(cachedChain => cachedChain.IssuanceRecordId)
            .OnDelete(DeleteBehavior.Cascade);

        // The certificate as DER, and the thumbprints of the Chain Certificates above it as one run
        // of 32-byte values in the order delivered. Binary, no length: a certificate's size is the
        // Certification Authority's to choose, and neither column is ever searched. No foreign key
        // to the Chain Certificates: the order is this chain's, and they are never swept.
        // Stryker disable once Statement : the property is mapped by convention already; the call only names it
        builder.Property(cachedChain => cachedChain.Certificate);
        // Stryker disable once Statement : the property is mapped by convention already; the call only names it
        builder.Property(cachedChain => cachedChain.ChainCertificateThumbprints);
    }
}
