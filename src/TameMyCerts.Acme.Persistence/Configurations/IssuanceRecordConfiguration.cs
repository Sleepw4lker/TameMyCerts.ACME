using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Persistence.Configurations;

/// <summary>
/// An Issuance Record, indexed the three ways it is looked up: by the certificate URL's
/// identifier; by issuer key identifier and serial number, which is how renewal information names
/// a certificate (ADR 0012); and by the certificate's thumbprint, which is how revocation finds
/// the very certificate it issued (ADR 0004).
/// </summary>
public sealed class IssuanceRecordConfiguration : IEntityTypeConfiguration<IssuanceRecord>
{
    /// <inheritdoc/>
    public void Configure(EntityTypeBuilder<IssuanceRecord> builder)
    {
        // Stryker disable once Statement : the table is named after its DbSet by convention already
        builder.ToTable("IssuanceRecords");
        builder.HasKey(record => record.Id).IsClustered(false);

        // Clustered on when the record was written, not on the random identifier, so that the
        // retention sweep, which deletes the oldest records, empties whole pages and the engine
        // gives them back (ADR 0021).
        builder.HasIndex(record => record.IssuedAtUtc).IsClustered();

        builder.Property(record => record.Id).IsOpaqueIdentifier();
        builder.Property(record => record.OrderId).IsOpaqueIdentifier();
        builder.Property(record => record.AccountId).IsOpaqueIdentifier();
        builder.HasIndex(record => record.AccountId);

        // A cn is at most 64 characters in Active Directory. Unicode: the raw cn, which nothing
        // checks for ASCII and an administrator may name in any script.
        builder.Property(record => record.CertificationAuthorityName).IsUnicode().HasMaxLength(64);
        builder.Property(record => record.CertificateTemplateName).IsUnicode().HasMaxLength(64);
        builder.Property(record => record.CertificateTemplateOid).IsAscii(CertificateTemplate.MaximumOidLength);

        // A configuration string is a host name and a CA name. Unicode: ICertConfig hands it over
        // with the Certification Authority's common name unsanitized, and that may hold any character.
        builder.Property(record => record.ConfigurationString).IsUnicode().HasMaxLength(320);

        // The serial number stays text, uppercase hex as certutil, the Certification Authority's
        // database, the Diagnostic Log and the Audit Events all print it, so that an operator finds
        // it in the database by the same text. The key identifier is a hash and stored as its bytes.
        builder.Property(record => record.SerialNumber).IsAscii(IssuanceRecord.MaximumSerialNumberOctets * 2);
        builder.Property(record => record.IssuerKeyIdentifier).IsUppercaseHexBytes(IssuanceRecord.MaximumKeyIdentifierOctets);
        builder.HasIndex(record => new { record.IssuerKeyIdentifier, record.SerialNumber });

        // A SHA-256, uppercase hex in the domain.
        builder.Property(record => record.CertificateThumbprint).IsUppercaseHexHash();
        builder.HasIndex(record => record.CertificateThumbprint).IsUnique();

        builder.Property(record => record.CsrHash).IsLowercaseHexHash();

        // ASCII: DNS names in A-labels and IP addresses; an Identifier with any other character is
        // refused before it is stored. No length: an Order may name a hundred Identifiers of up to
        // 253 characters each, which is past what a column of explicit length holds. Typical rows
        // carry a name or three and stay in the row.
        builder.Property(record => record.Identifiers).IsAscii();

        // A SHA-256, lowercase hex in the domain. The duplicate certificate limit counts the records
        // of one Identifier set issued since a moment, across Accounts (ADR 0076): equality on the
        // hash, a range on the time.
        builder.Property(record => record.IdentifierSetHash).IsLowercaseHexHash();
        // The revocation is included, so that the daily evaluation of certificates not renewed finds
        // a later certificate for the set that was not revoked in the index alone (ADR 0009).
        builder.HasIndex(record => new { record.IdentifierSetHash, record.IssuedAtUtc })
            .IncludeProperties(record => record.RevokedAtUtc);

        // As ticks: SQL Server's time type stops at a day, and an overlap period is weeks.
        builder.Property(record => record.TemplateOverlapPeriod).HasConversion<long>();

        // The request as the CSR stated it, which a renewal's template is chosen for (ADR 0062).
        // The usages have no length: a CSR under a named Profile may ask for any number of them,
        // and the record of a certificate the Certification Authority has issued must not fail on it.
        builder.Property(record => record.KeyAlgorithmOid).IsAscii(IssuanceRecord.MaximumKeyAlgorithmOidLength);
        builder.Property(record => record.RequestedExtendedKeyUsages).IsAscii();

        // The retention sweep deletes by certificate expiry.
        builder.HasIndex(record => record.NotAfterUtc);

        // The daily evaluation of certificates not renewed reads the records whose Renewal Window
        // has opened and that it has not settled: three equality seeks on the notice, each a range
        // on the window, so that a settled record, renewed or expired, is never read again (ADR 0009).
        // By name, as the statuses are: the documented query for the certificates not renewed reads it.
        // It includes what settling a record asks of it, the Identifier set and the revocation; the
        // issue time is the clustered key and in every index already. So the settlement decides from
        // the index alone and touches in the table only the rows it changes.
        builder.Property(record => record.RenewalNotice).HasConversion<string>().IsAscii(16);
        builder.HasIndex(record => new { record.RenewalNotice, record.RenewalWindowOpensAtUtc })
            .IncludeProperties(record => new { record.IdentifierSetHash, record.RevokedAtUtc });

        // The correlation identifier of a background cycle, sixteen hex digits, with room to spare.
        builder.Property(record => record.RenewalNoticeMovedBy).IsAscii(64);
    }
}
