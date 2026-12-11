using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using TameMyCerts.Acme.Domain.Nonces;

namespace TameMyCerts.Acme.Persistence.Configurations;

/// <summary>
/// Nonces, organised for the two things done to them: one is consumed by value, and the expired
/// ones are swept by expiry.
/// </summary>
/// <remarks>
/// The table is clustered on expiry rather than on its key, so that the sweep — the one query
/// that touches many rows — is a range scan from the oldest nonce forward instead of a seek per
/// row (ADR 0021). Consuming a nonce seeks the non-clustered key. The clustering is a SQL
/// Server annotation the other provider ignores, so the model stays provider-neutral (ADR 0006).
/// </remarks>
public sealed class NonceConfiguration : IEntityTypeConfiguration<Nonce>
{
    /// <inheritdoc/>
    public void Configure(EntityTypeBuilder<Nonce> builder)
    {
        // Stryker disable once Statement : the table is named after its DbSet by convention already
        builder.ToTable("Nonces");
        builder.HasKey(nonce => nonce.Value).IsClustered(false);
        builder.Property(nonce => nonce.Value).IsOpaqueIdentifier();

        builder.HasIndex(nonce => nonce.ExpiresAtUtc).IsClustered();
    }
}
