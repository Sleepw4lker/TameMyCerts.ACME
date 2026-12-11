using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using TameMyCerts.Acme.Domain.Orders;

namespace TameMyCerts.Acme.Persistence.Configurations;

/// <summary>
/// An Authorization, indexed the way reuse looks it up: by Account and Identifier. The Identifier
/// value is stored in its canonical lowercase spelling, so the lookup means the same thing under
/// either provider's collation (ADR 0006).
/// </summary>
public sealed class AuthorizationConfiguration : IEntityTypeConfiguration<Authorization>
{
    /// <inheritdoc/>
    public void Configure(EntityTypeBuilder<Authorization> builder)
    {
        // Stryker disable once Statement : the table is named after its DbSet by convention already
        builder.ToTable("Authorizations");
        builder.HasKey(authorization => authorization.Id).IsClustered(false);

        // Clustered on creation, not on the random identifier, so that the retention sweep, which
        // deletes the oldest rows, empties whole pages and the engine gives them back (ADR 0021).
        builder.HasIndex(authorization => authorization.CreatedAtUtc).IsClustered();

        builder.Property(authorization => authorization.Id).IsOpaqueIdentifier();
        builder.Property(authorization => authorization.AccountId).IsOpaqueIdentifier();
        // Stryker disable once Statement : EF Core finds the same relationship from the navigation and its key's name
        builder.HasOne(authorization => authorization.Account)
            .WithMany()
            .HasForeignKey(authorization => authorization.AccountId);

        builder.Property(authorization => authorization.IdentifierType).HasConversion<string>().IsAscii(8);

        // A DNS name in A-labels or an IP address: an Identifier with any other character is
        // refused before it is stored.
        builder.Property(authorization => authorization.IdentifierValue).IsAscii(253);

        // Reuse asks for the values of all of a new Order's Identifiers at once, so the value
        // comes right after the Account, and the status and expiry it filters on are in the key
        // too, so that on either provider a row it passes over is never read from the table
        // (ADR 0006). On SQL Server the index carries the two columns it does not otherwise hold
        // (the clustered key it holds anyway), so the lookup never reads the table at all: with
        // a key lookup per row it might return, SQL Server would rather scan the table.
        builder.HasIndex(authorization => new
        {
            authorization.AccountId,
            authorization.IdentifierValue,
            authorization.IdentifierType,
            authorization.Status,
            authorization.ExpiresAtUtc,
        })
            .IncludeProperties(authorization => new { authorization.Id, authorization.Version });
        // Stryker disable once Statement : a property with only a computed getter is not mapped by convention
        builder.Ignore(authorization => authorization.Identifier);

        builder.Property(authorization => authorization.Status).HasConversion<string>().IsAscii(16);

        // The retention sweep deletes by expiry.
        builder.HasIndex(authorization => authorization.ExpiresAtUtc);

        // Stryker disable once Statement : EF Core finds the same relationship from the two navigations and the key's name
        builder.HasMany(authorization => authorization.Challenges)
            .WithOne(challenge => challenge.Authorization)
            .HasForeignKey(challenge => challenge.AuthorizationId);

        builder.Property(authorization => authorization.Version).IsConcurrencyToken();
    }
}
