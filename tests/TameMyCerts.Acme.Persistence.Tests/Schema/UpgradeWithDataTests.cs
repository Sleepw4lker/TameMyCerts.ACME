using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Persistence.Schema;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Persistence.Tests.Schema;

/// <summary>
/// An upgrade keeps the data: a database left at any migration, with rows in it, takes the rest
/// of the chain the way the installer applies it (ADR 0029), and every row reads back through the
/// stores as it was written. SQL Server only, because migrations are generated for it alone; the
/// fast suite skips this.
/// </summary>
/// <remarks>
/// <para>
/// Each migration is a starting point of its own, the last one included: the database is
/// migrated to it and no further, seeded, migrated to the end and read back. A migration added
/// later is therefore tested against data from every schema before it, without a change here.
/// </para>
/// <para>
/// Upgrade-with-data coverage starts at 1.0. The migrations written before the first release were
/// folded into one, <c>InitialCreate</c> (ADR 0029), and the seeders that wrote their intermediate
/// schemas in raw SQL went with them. While <c>InitialCreate</c> is the only migration, the test
/// creates the schema in an empty database, writes a row of each kind and reads it back after an
/// upgrade that has nothing left to apply; the harness is in place before the first real upgrade
/// needs it.
/// </para>
/// <para>
/// Seeding goes through today's stores, which write today's model. That works at an older
/// migration only while the schema there accepts what today's model writes. A migration that
/// breaks this (a required column added, a table split, a column renamed) adds a seeder to
/// <see cref="s_olderSchemaSeeders"/> in the same pull request, keyed by that migration: it writes
/// the same rows in raw SQL as the schema before that migration has them, and returns them as
/// today's model should read them once upgraded, defaults the migration fills in included. A
/// starting point uses the seeder of the first key that sorts after it, and the stores when no
/// key does. A seeder, like the migration it stands before, is never changed once shipped.
/// </para>
/// </remarks>
public sealed class UpgradeWithDataTests
{
    // RFC 7638 §3.1.
    private const string FirstKey =
        """{"kty":"RSA","e":"AQAB","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"}""";

    // RFC 7517 appendix A.1, the EC key: the key the Account changes to.
    private const string SecondKey =
        """{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}""";

    /// <summary>
    /// The per-migration hook described on the class: seeders for the schemas today's stores can
    /// no longer write, keyed by the migration that changed the schema.
    /// </summary>
    private static readonly SortedDictionary<string, Func<TestDatabaseConnection, FakeTimeProvider, Task<SeededRows>>> s_olderSchemaSeeders =
        new(StringComparer.Ordinal);

    /// <summary>Every migration the binaries carry, oldest first: the starting points.</summary>
    public static TheoryData<string> Migrations()
    {
        using AcmeDbContext context = new DesignTimeAcmeDbContextFactory().CreateDbContext([]);

        return [.. DatabaseSchema.Known(context)];
    }

    [Theory]
    [MemberData(nameof(Migrations))]
    public async Task An_upgrade_from_the_migration_keeps_every_row_written_before_it(string startingPoint)
    {
        Assert.SkipWhen(TestDatabaseConnection.SqlServer is null, "Set " + TestDatabaseConnection.SqlServerVariable + " to run against SQL Server.");
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;

        using var database = TestDatabaseConnection.Open();
        FakeTimeProvider clock = new(new DateTimeOffset(2026, 3, 1, 12, 0, 0, TimeSpan.Zero));

        await MigrateAsync(database, startingPoint, cancellationToken);

        Func<TestDatabaseConnection, FakeTimeProvider, Task<SeededRows>> seed = s_olderSchemaSeeders
            .Where(seeder => string.CompareOrdinal(startingPoint, seeder.Key) < 0)
            .Select(seeder => seeder.Value)
            .FirstOrDefault(SeedThroughStoresAsync);
        SeededRows seeded = await seed(database, clock);

        await MigrateAsync(database, null, cancellationToken);

        await using (AcmeDbContext context = database.NewContext())
        {
            Assert.Equal(
                DatabaseSchema.Known(context),
                await context.Database.GetAppliedMigrationsAsync(cancellationToken));
        }

        await AssertReadsBackAsync(database, clock, seeded, cancellationToken);
    }

    /// <summary>Applies the migrations up to and including <paramref name="target"/>, or all of them for null.</summary>
    private static async Task MigrateAsync(TestDatabaseConnection database, string? target, CancellationToken cancellationToken)
    {
        await using AcmeDbContext context = database.NewContext();

        await context.GetService<IMigrator>().MigrateAsync(target, cancellationToken);
    }

    /// <summary>
    /// One of each kind of row, written the way the ACME Server writes them: an Account that has
    /// changed its key once, an issued Order with its Authorization and two Challenges, the
    /// Issuance Record with its cached chain and the two Chain Certificates it names, and a nonce.
    /// </summary>
    private static async Task<SeededRows> SeedThroughStoresAsync(TestDatabaseConnection database, FakeTimeProvider clock)
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        DbContextOptionsBuilder<AcmeDbContext> optionsBuilder = new();
        database.Configure(optionsBuilder);
        DbContextOptions<AcmeDbContext> options = optionsBuilder.Options;

        Account account;

        await using (AcmeDbContext context = database.NewContext())
        {
            AccountStore accounts = new(context, clock);
            account = (await accounts.CreateAsync(Key(FirstKey), true, cancellationToken)).Account;

            clock.Advance(TimeSpan.FromMinutes(5));
            Assert.True(await accounts.TryChangeKeyAsync(account, Key(SecondKey), cancellationToken));
        }

        List<AccountKeyHistoryEntry> history;

        await using (AcmeDbContext context = database.NewContext())
        {
            history = await context.AccountKeyHistory
                .AsNoTracking()
                .Where(entry => entry.AccountId == account.Id)
                .OrderBy(entry => entry.Id)
                .ToListAsync(cancellationToken);
        }

        clock.Advance(TimeSpan.FromMinutes(5));
        DateTime now = clock.GetUtcNow().UtcDateTime;
        Identifier[] identifiers = [new(IdentifierType.Dns, "www.example.test")];

        Order order = new()
        {
            Id = "order-upgrade",
            AccountId = account.Id,
            IdentifierSetHash = Identifier.SetHash(identifiers),
            CertificateTemplateName = "AcmeWebServer",
            CertificateTemplateOid = "1.3.6.1.4.1.311.21.8.1000.1",
            Replaces = "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE",
            CreatedAtUtc = now,
            ExpiresAtUtc = now + Order.Lifetime,
        };

        Authorization authorization = new()
        {
            CreatedAtUtc = now,
            Id = "authorization-upgrade",
            AccountId = account.Id,
            IdentifierType = identifiers[0].Type,
            IdentifierValue = identifiers[0].Value,
            ExpiresAtUtc = now + Authorization.ValidLifetime,
            Status = AuthorizationStatus.Valid,
        };

        Challenge validated = new()
        {
            CreatedAtUtc = now,
            Id = "challenge-upgrade-http",
            AuthorizationId = authorization.Id,
            Type = "http-01",
            Token = Challenge.NewToken(),
        };
        validated.Succeed(now);

        Challenge untried = new()
        {
            CreatedAtUtc = now,
            Id = "challenge-upgrade-dns",
            AuthorizationId = authorization.Id,
            Type = "dns-01",
            Token = Challenge.NewToken(),
        };

        authorization.Challenges.Add(validated);
        authorization.Challenges.Add(untried);
        order.Authorizations.Add(authorization);

        ChainCertificate[] chain = [ChainCertificate.Of([0x30, 0x01, 0x01]), ChainCertificate.Of([0x30, 0x01, 0x02])];
        string csrHash = TestHashes.LowercaseHex("csr-upgrade");

        IssuanceRecord record = new()
        {
            Id = "certificate-upgrade",
            OrderId = order.Id,
            AccountId = account.Id,
            Identifiers = Identifier.Join(identifiers),
            IdentifierSetHash = Identifier.SetHash(identifiers),
            CertificationAuthorityName = "CONTOSO-ISSUING-CA",
            CertificateTemplateName = order.CertificateTemplateName,
            CertificateTemplateOid = order.CertificateTemplateOid,
            TemplateRevision = 100,
            TemplateOverlapPeriod = TimeSpan.FromDays(42),
            RenewalWindowOpensAtUtc = now.AddYears(1).AddDays(-42),
            KeyAlgorithmOid = "1.2.840.10045.2.1 on curve 1.2.840.10045.3.1.7",
            RsaKeySize = 0,
            RequestedExtendedKeyUsages = "1.3.6.1.5.5.7.3.1",
            ProfileNamed = false,
            ConfigurationString = "ca.example.test\\CONTOSO-ISSUING-CA",
            RequestId = 4711,
            SerialNumber = "1A0000000000000000000000000000000000AB",
            IssuerKeyIdentifier = TestHashes.UppercaseHex("issuer-key"),
            CertificateThumbprint = TestHashes.UppercaseHex("thumbprint-upgrade"),
            CsrHash = csrHash,
            IssuedAtUtc = now,
            NotAfterUtc = now.AddYears(1),
        };
        var cachedChain = CachedChain.Of(record, [0x30, 0x00], chain, Order.Lifetime);
        record.AdviseRenewal(now);

        await using (AcmeDbContext context = database.NewContext())
        {
            OrderStore orders = new(context, options);
            IssuanceRecordStore records = new(context, options);
            ChainCertificateStore chainCertificates = new(context, options);

            await orders.AddAsync(order, cancellationToken);
            order.BeginSubmission(csrHash, record.CertificationAuthorityName, now);

            Assert.Null(await chainCertificates.AddIfAbsentAsync(chain, cancellationToken));
            records.Add(record);
            records.Add(cachedChain);
            order.Issue(record.Id);
            await orders.SaveAsync(cancellationToken);
        }

        string nonce;

        await using (AcmeDbContext context = database.NewContext())
        {
            nonce = await new NonceStore(context, clock).IssueAsync(cancellationToken);
        }

        ServedCertificateTemplate served = new(record.CertificationAuthorityName, record.CertificateTemplateOid);

        await using (AcmeDbContext context = database.NewContext())
        {
            await new ServedCertificateTemplateStore(context, options).AddAsync([served], cancellationToken);
        }

        return new SeededRows(account, history, order, authorization, [validated, untried], record, cachedChain, chain, nonce, served);
    }

    private static async Task AssertReadsBackAsync(
        TestDatabaseConnection database,
        FakeTimeProvider clock,
        SeededRows seeded,
        CancellationToken cancellationToken)
    {
        DbContextOptionsBuilder<AcmeDbContext> options = new();
        database.Configure(options);
        await using AcmeDbContext context = database.NewContext();

        AssertSameRow(context, seeded.Account, await new AccountStore(context, clock).FindByIdAsync(seeded.Account.Id, cancellationToken));

        Assert.Equal(
            seeded.KeyHistory.Select(entry => entry.Thumbprint).Order(StringComparer.Ordinal),
            (await new AccountKeyHistoryStore(context).DistinctThumbprintsAsync(seeded.Account.Id, cancellationToken)).Order(StringComparer.Ordinal));
        List<AccountKeyHistoryEntry> history = await context.AccountKeyHistory
            .AsNoTracking()
            .Where(entry => entry.AccountId == seeded.Account.Id)
            .OrderBy(entry => entry.Id)
            .ToListAsync(cancellationToken);
        Assert.Equal(seeded.KeyHistory.Count, history.Count);
        foreach ((AccountKeyHistoryEntry expected, AccountKeyHistoryEntry actual) in seeded.KeyHistory.Zip(history))
        {
            AssertSameRow(context, expected, actual);
        }

        Order? order = await new OrderStore(context, options.Options).FindByIdAsync(seeded.Order.Id, cancellationToken);
        AssertSameRow(context, seeded.Order, order);
        Assert.Equal([seeded.Authorization.Id], order!.Authorizations.Select(authorization => authorization.Id));

        AssertSameRow(context, seeded.Authorization, await new AuthorizationStore(context).FindByIdAsync(seeded.Authorization.Id, cancellationToken));

        foreach (Challenge challenge in seeded.Challenges)
        {
            AssertSameRow(context, challenge, await new ChallengeStore(context).FindByIdAsync(challenge.Id, cancellationToken));
        }

        IssuanceRecord? record = await new IssuanceRecordStore(context, options.Options).FindByIdAsync(seeded.IssuanceRecord.Id, cancellationToken);
        AssertSameRow(context, seeded.IssuanceRecord, record);

        IReadOnlyList<ChainCertificate> chainCertificates = await new ChainCertificateStore(context, options.Options)
            .FindAsync([.. seeded.ChainCertificates.Select(chainCertificate => chainCertificate.Thumbprint)], cancellationToken);
        Assert.Equal(seeded.ChainCertificates.Count, chainCertificates.Count);
        foreach (ChainCertificate expected in seeded.ChainCertificates)
        {
            AssertSameRow(context, expected, chainCertificates.SingleOrDefault(actual => actual.Thumbprint.AsSpan().SequenceEqual(expected.Thumbprint)));
        }

        CachedChain? cachedChain = await new IssuanceRecordStore(context, options.Options)
            .FindCachedChainAsync(seeded.IssuanceRecord.Id, cancellationToken);
        AssertSameRow(context, seeded.CachedChain, cachedChain);
        Assert.NotNull(cachedChain!.PemChain(chainCertificates));
        Assert.Equal(seeded.CachedChain.PemChain(seeded.ChainCertificates), cachedChain.PemChain(chainCertificates));

        // Consuming proves the nonce is there and its expiry survived: an expired one is refused.
        Assert.True(await new NonceStore(context, clock).ConsumeAsync(seeded.Nonce, cancellationToken));

        Assert.Equal([seeded.ServedCertificateTemplate], await new ServedCertificateTemplateStore(context, options.Options).AllAsync(cancellationToken));
    }

    /// <summary>
    /// Every column today's model maps on the entity, compared by value: a column a later migration
    /// adds is compared without a change here, and a byte array by its content.
    /// </summary>
    private static void AssertSameRow<T>(AcmeDbContext context, T expected, T? actual)
        where T : class
    {
        Assert.NotNull(actual);
        IEntityType type = context.Model.FindEntityType(typeof(T))!;

        foreach (IProperty property in type.GetProperties().Where(property => !property.IsShadowProperty()))
        {
            object? written = property.GetGetter().GetClrValueUsingContainingEntity(expected);
            object? read = property.GetGetter().GetClrValueUsingContainingEntity(actual);
            bool same = written is byte[] writtenBytes && read is byte[] readBytes
                ? writtenBytes.AsSpan().SequenceEqual(readBytes)
                : Equals(written, read);

            Assert.True(same, $"{type.ClrType.Name}.{property.Name} was written as {Show(written)} and reads back as {Show(read)}.");
        }
    }

    private static string Show(object? value) => value switch
    {
        null => "null",
        byte[] bytes => Convert.ToHexString(bytes),
        _ => value.ToString() ?? "",
    };

    private static AccountKey Key(string jwk)
    {
        using var document = JsonDocument.Parse(jwk);

        return AccountKey.Parse(document.RootElement).Key!;
    }

    /// <summary>The rows a seeder wrote, as today's model reads them once the upgrade is through.</summary>
    private sealed record SeededRows(
        Account Account,
        IReadOnlyList<AccountKeyHistoryEntry> KeyHistory,
        Order Order,
        Authorization Authorization,
        IReadOnlyList<Challenge> Challenges,
        IssuanceRecord IssuanceRecord,
        CachedChain CachedChain,
        IReadOnlyList<ChainCertificate> ChainCertificates,
        string Nonce,
        ServedCertificateTemplate ServedCertificateTemplate);
}
