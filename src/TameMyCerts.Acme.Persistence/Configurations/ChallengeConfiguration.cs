using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using TameMyCerts.Acme.Domain.Orders;

namespace TameMyCerts.Acme.Persistence.Configurations;

/// <summary>
/// A Challenge, indexed as the Validation queue reads it: processing Challenges by the time their
/// next attempt is due.
/// </summary>
public sealed class ChallengeConfiguration : IEntityTypeConfiguration<Challenge>
{
    /// <summary>
    /// Until when a node's claim on the Challenge holds: while it does, no other node attempts the
    /// Challenge (ADR 0005). Null when no node holds one. A column of the queue, not of the
    /// Challenge: nothing outside the store reads it.
    /// </summary>
    public const string ClaimedUntilUtc = nameof(ClaimedUntilUtc);

    /// <inheritdoc/>
    public void Configure(EntityTypeBuilder<Challenge> builder)
    {
        // Stryker disable once Statement : the table is named after its DbSet by convention already
        builder.ToTable("Challenges");
        builder.HasKey(challenge => challenge.Id).IsClustered(false);

        // Clustered on creation, not on the random identifier, so that the retention sweep, which
        // deletes them with the oldest Authorizations, empties whole pages and the engine gives
        // them back (ADR 0021).
        builder.HasIndex(challenge => challenge.CreatedAtUtc).IsClustered();

        builder.Property(challenge => challenge.Id).IsOpaqueIdentifier();
        builder.Property(challenge => challenge.AuthorizationId).IsOpaqueIdentifier();
        builder.Property(challenge => challenge.Type).IsAscii(16);
        builder.Property(challenge => challenge.Token).IsAscii(64);
        builder.Property(challenge => challenge.Status).HasConversion<string>().IsAscii(16);
        builder.Property<DateTime?>(ClaimedUntilUtc);

        // The claim is the last key column, so that the queue's reads leave out the claimed
        // Challenges from the index alone.
        builder.HasIndex(nameof(Challenge.Status), nameof(Challenge.NextAttemptAtUtc), nameof(Challenge.AuthorizationId), ClaimedUntilUtc);

        builder.Property(challenge => challenge.ErrorType).IsAscii(128);

        // Unicode: the detail carries text from remote hosts and DNS records and the operating
        // system's localized error messages.
        builder.Property(challenge => challenge.ErrorDetail).IsUnicode().HasMaxLength(Challenge.MaximumErrorDetailLength);
        // Stryker disable once Statement : a property with only a computed getter is not mapped by convention
        builder.Ignore(challenge => challenge.Error);

        builder.Property(challenge => challenge.Version).IsConcurrencyToken();
    }
}
