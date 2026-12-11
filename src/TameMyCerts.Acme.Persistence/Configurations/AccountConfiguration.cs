using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using TameMyCerts.Acme.Domain.Accounts;

namespace TameMyCerts.Acme.Persistence.Configurations;

/// <summary>
/// Accounts are keyed by JWK thumbprint (ADR 0050): the unique index is what turns two concurrent
/// registrations of one key into one Account.
/// </summary>
public sealed class AccountConfiguration : IEntityTypeConfiguration<Account>
{
    /// <inheritdoc/>
    public void Configure(EntityTypeBuilder<Account> builder)
    {
        // Stryker disable once Statement : the table is named after its DbSet by convention already
        builder.ToTable("Accounts");
        // Stryker disable once Statement : a property named Id is the key by convention already
        builder.HasKey(account => account.Id);

        builder.Property(account => account.Id).IsOpaqueIdentifier();

        // A SHA-256 (RFC 7638), base64url in the domain and its 32 bytes here, so that the unique
        // index compares the key and not the letter case of its encoding.
        builder.Property(account => account.Thumbprint).IsBase64UrlHash();
        builder.HasIndex(account => account.Thumbprint).IsUnique();

        // The retention sweep reads the Accounts not seen for the dormancy period, oldest first.
        builder.HasIndex(account => account.LastSeenAtUtc);

        // The canonical JWK the ACME Server rebuilds, ASCII by construction. Sized for the largest
        // key a later release may plausibly accept, because widening it after v1.0.0 is a migration:
        // an ML-DSA-87 public key (2592 octets) as an AKP JWK is about 3500 characters, and a
        // composite key, ML-DSA-87 with an RSA key beside it, about 4200 with RSA-4096 and 4900
        // with RSA-8192. Today's largest, RSA-8192, is about 1400. 8000 is the widest bounded
        // varchar SQL Server has; varchar(max) would hold nothing a key needs, only drop the
        // bound. A column stores only what a value takes, so the width costs nothing. SQLite
        // stores TEXT without a length either way, so on both providers the key's reader, not
        // the column, is what refuses an oversized key.
        builder.Property(account => account.PublicKey).IsAscii(8000);

        builder.Property(account => account.Status).HasConversion<string>().IsAscii(16);

        // Application-managed rather than rowversion, so the model stays provider-neutral (ADR 0006).
        builder.Property(account => account.Version).IsConcurrencyToken();
    }
}
