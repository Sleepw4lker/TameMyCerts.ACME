using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using TameMyCerts.Acme.Domain.Accounts;

namespace TameMyCerts.Acme.Persistence.Configurations;

/// <summary>
/// The Account Key History: a row per key an Account has had. It goes with the Account, which is
/// what the cascade is for, so the retention sweep needs no statement of its own.
/// </summary>
public sealed class AccountKeyHistoryEntryConfiguration : IEntityTypeConfiguration<AccountKeyHistoryEntry>
{
    /// <inheritdoc/>
    public void Configure(EntityTypeBuilder<AccountKeyHistoryEntry> builder)
    {
        // Stryker disable once Statement : the table is named after its DbSet by convention already
        builder.ToTable("AccountKeyHistory");
        // Stryker disable once Statement : a property named Id is the key by convention already
        builder.HasKey(entry => entry.Id);

        builder.Property(entry => entry.AccountId).IsOpaqueIdentifier();
        builder.Property(entry => entry.Thumbprint).IsBase64UrlHash();

        // The one read: an Account's keys, in the order they took effect.
        builder.HasIndex(entry => new { entry.AccountId, entry.EffectiveAtUtc });

        builder.HasOne<Account>()
            .WithMany()
            .HasForeignKey(entry => entry.AccountId)
            .OnDelete(DeleteBehavior.Cascade)
            .IsRequired();
    }
}
