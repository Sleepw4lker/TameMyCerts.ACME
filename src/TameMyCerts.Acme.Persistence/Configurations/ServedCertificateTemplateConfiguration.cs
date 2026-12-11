using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using TameMyCerts.Acme.Domain.Directory;

namespace TameMyCerts.Acme.Persistence.Configurations;

/// <summary>
/// A Published Template seen Servable at least once, keyed by its Certification Authority's name
/// and its Certificate Template's OID (ADR 0063). The table holds a row per Published Template ever
/// served, read whole every background cycle.
/// </summary>
public sealed class ServedCertificateTemplateConfiguration : IEntityTypeConfiguration<ServedCertificateTemplate>
{
    /// <inheritdoc/>
    public void Configure(EntityTypeBuilder<ServedCertificateTemplate> builder)
    {
        // Stryker disable once Statement : the table is named after its DbSet by convention already
        builder.ToTable("ServedCertificateTemplates");
        builder.HasKey(served => new { served.CertificationAuthorityName, served.CertificateTemplateOid });

        // The name as the directory holds it, as the Issuance Records keep it.
        builder.Property(served => served.CertificationAuthorityName).IsUnicode().HasMaxLength(64);
        builder.Property(served => served.CertificateTemplateOid).IsAscii(CertificateTemplate.MaximumOidLength);
    }
}
