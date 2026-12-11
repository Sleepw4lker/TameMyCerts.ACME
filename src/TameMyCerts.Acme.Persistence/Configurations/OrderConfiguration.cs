using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Orders;

namespace TameMyCerts.Acme.Persistence.Configurations;

/// <summary>
/// An Order and the Authorizations it holds. Many-to-many, because a valid Authorization within
/// its reuse window is shared by every Order the Account places for that Identifier.
/// </summary>
public sealed class OrderConfiguration : IEntityTypeConfiguration<Order>
{
    /// <inheritdoc/>
    public void Configure(EntityTypeBuilder<Order> builder)
    {
        // Stryker disable once Statement : the table is named after its DbSet by convention already
        builder.ToTable("Orders");
        builder.HasKey(order => order.Id).IsClustered(false);

        // Clustered on creation, not on the random identifier, so that the retention sweep, which
        // deletes the oldest rows, empties whole pages and the engine gives them back (ADR 0021).
        builder.HasIndex(order => order.CreatedAtUtc).IsClustered();

        builder.Property(order => order.Id).IsOpaqueIdentifier();
        builder.Property(order => order.AccountId).IsOpaqueIdentifier();

        // A SHA-256, lowercase hex in the domain. Order reuse looks an Account's unfinished Orders
        // up by the hash of the Identifier set a newOrder names (ADR 0077), a seek on both columns
        // that the list's index below could only answer by reading every Order of the Account. Not
        // unique: once an Order is valid, invalid or expired the same request legitimately has
        // another, and two newOrders racing may both place one, which is accepted.
        builder.Property(order => order.IdentifierSetHash).IsLowercaseHexHash();
        builder.HasIndex(order => new { order.AccountId, order.IdentifierSetHash });

        // The Account's Orders list reads a page of them in creation order from a keyset cursor
        // (ADR 0089): a seek on the Account from the cursor's position, in the order the page is
        // returned in, so the database stops at the page's end and sorts nothing. The status and
        // expiry the list drops Orders by are included, so that an Order it drops is passed over in
        // the index and only those it lists are read from the table.
        builder.HasIndex(order => new { order.AccountId, order.CreatedAtUtc, order.Id })
            .IncludeProperties(order => new { order.Status, order.ExpiresAtUtc });

        // A cn is at most 64 characters in Active Directory. Both are null until chosen: the
        // template at newOrder when a profile is named or at finalization otherwise, the
        // Certification Authority with the intent to submit (ADR 0050, ADR 0061). Unicode: the raw
        // cn, which nothing checks for ASCII and an administrator may name in any script.
        builder.Property(order => order.CertificationAuthorityName).IsUnicode().HasMaxLength(64);
        builder.Property(order => order.CertificateTemplateName).IsUnicode().HasMaxLength(64);
        builder.Property(order => order.CertificateTemplateOid).IsAscii(CertificateTemplate.MaximumOidLength);

        builder.Property(order => order.Status).HasConversion<string>().IsAscii(16);

        // The retention sweep deletes by expiry and by when finalization failed; the orphan sweep
        // reads processing Orders by when their submission began.
        builder.HasIndex(order => order.ExpiresAtUtc);
        builder.HasIndex(order => order.FailedAtUtc);
        builder.HasIndex(order => new { order.Status, order.SubmittedAtUtc });

        builder.Property(order => order.CsrHash).IsLowercaseHexHash();
        builder.Property(order => order.CertificateId).IsOpaqueIdentifier();

        // The Replacement Claim, looked up by the certificate identifier a later Order names, to
        // find whether one still stands (RFC 9773 §5). Not unique: a released claim leaves its
        // Order behind until retention sweeps it, and the Order that then takes the claim is a
        // second row with the same value.
        builder.Property(order => order.Replaces).IsAscii(Order.MaximumReplacesLength);
        builder.HasIndex(order => order.Replaces);
        builder.Property(order => order.ErrorType).IsAscii(128);

        // Unicode: the detail carries the Certification Authority's localized disposition message
        // and the operating system's error text.
        builder.Property(order => order.ErrorDetail).IsUnicode().HasMaxLength(Order.MaximumErrorDetailLength);

        // Stryker disable once Statement : a property with only a computed getter is not mapped by convention
        builder.Ignore(order => order.Error);
        builder.Ignore(order => order.Identifiers);

        // The join columns are identifiers like the keys they refer to, configured here rather than
        // left to inherit the keys' facets.
        builder.HasMany(order => order.Authorizations)
            .WithMany()
            .UsingEntity(
                "OrderAuthorizations",
                join =>
                {
                    join.Property<string>("AuthorizationsId").IsOpaqueIdentifier();
                    join.Property<string>("OrderId").IsOpaqueIdentifier();
                });

        builder.Ignore(order => order.AuthorizationsInOrder);

        // Application-managed rather than rowversion, so the model stays provider-neutral (ADR 0006).
        builder.Property(order => order.Version).IsConcurrencyToken();
    }
}
