using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Persistence.Configurations;

/// <summary>
/// A Chain Certificate, keyed by its SHA-256 thumbprint as 32 bytes. Nothing refers to it by a
/// foreign key: the cached chains name it by thumbprint, in their own order (ADR 0022).
/// </summary>
public sealed class ChainCertificateConfiguration : IEntityTypeConfiguration<ChainCertificate>
{
    /// <inheritdoc/>
    public void Configure(EntityTypeBuilder<ChainCertificate> builder)
    {
        // Stryker disable once Statement : the table is named after its DbSet by convention already
        builder.ToTable("ChainCertificates");
        builder.HasKey(chainCertificate => chainCertificate.Thumbprint);

        builder.Property(chainCertificate => chainCertificate.Thumbprint)
            .HasMaxLength(ChainCertificate.ThumbprintLength)
            .IsFixedLength()
            .ValueGeneratedNever();

        // DER, of whatever length the Certification Authority's certificate has.
        // Stryker disable once Statement : the property is mapped by convention already; the call only names it
        builder.Property(chainCertificate => chainCertificate.Certificate);
    }
}
