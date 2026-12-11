using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Persistence.Capacity;
using TameMyCerts.Acme.Server.Tests.Endpoints;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Tests;
using Authorization = TameMyCerts.Acme.Domain.Orders.Authorization;

namespace TameMyCerts.Acme.Server.Tests.Capacity;

/// <summary>
/// Full clears on its own (ADR 0021): a database that reached its limit gets below it
/// again as the retention sweep deletes what has outlived its purpose, with nobody running index
/// maintenance. That holds only because the swept tables are clustered on when their rows were
/// created, so that deleting the oldest rows empties whole pages, which the engine then gives
/// back; clustered on a random key, every page keeps a survivor and the used space stays where
/// it was. The same holds for the cached chains the cache sweep discards (ADR 0022). SQL Server
/// only: the used space is the engine's own measurement.
/// </summary>
public sealed class DatabaseFullClearsTests
{
    /// <summary>Small enough to fill in seconds, large enough that the fresh schema is a fraction of it.</summary>
    private const long LimitBytes = 24L * 1024 * 1024;

    /// <summary>The share of what is filled in that is old enough to be swept: the oldest four fifths.</summary>
    private const double SweptShare = 0.8;

    private const int IssuancesPerBatch = 200;

    private const string NewOrderPayload = """{"identifiers":[{"type":"dns","value":"www.example.test"}]}""";

    /// <summary>How long the engine is given to deallocate the pages the sweep emptied: its ghost cleanup runs every few seconds.</summary>
    private static readonly TimeSpan s_deallocationTimeout = TimeSpan.FromMinutes(2);

    [Fact]
    public async Task A_database_filled_past_its_limit_falls_back_below_it_as_the_sweep_deletes_the_oldest_rows()
    {
        Assert.SkipWhen(TestDatabaseConnection.SqlServer is null, "Set " + TestDatabaseConnection.SqlServerVariable + " to run against SQL Server.");
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer"))
            .WithDatabaseMeasuredByTheEngine()
            .WithSetting("Acme:Database:SizeLimitBytes", LimitBytes.ToString(CultureInfo.InvariantCulture));
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(cancellationToken);
        DateTime now = harness.Clock.GetUtcNow().UtcDateTime;

        // Issuances two months ago, past every retention period by now, and issuances of the last
        // two hours, which are kept: what a sweep finds in a database that filled up while it was
        // not keeping pace. The kept fifth is enough to hold on to every page of a table
        // clustered on its random identifier.
        long empty = await UsedBytesAsync(harness, cancellationToken);
        long sweptUntil = empty + (long)((LimitBytes - empty) * SweptShare);
        int issuances = 0;
        while (await UsedBytesAsync(harness, cancellationToken) < sweptUntil)
        {
            await IssueAsync(harness, client.AccountId, now.AddDays(-60), issuances, IssuancesPerBatch, cancellationToken);
            issuances += IssuancesPerBatch;
        }

        int swept = issuances;
        while (await UsedBytesAsync(harness, cancellationToken) < LimitBytes)
        {
            await IssueAsync(harness, client.AccountId, now.AddHours(-2), issuances, IssuancesPerBatch, cancellationToken);
            issuances += IssuancesPerBatch;
        }

        // Measured on its own first, so that the gate is seen to close before any sweep has run.
        await MeasureAsync(harness, cancellationToken);
        long full = await UsedBytesAsync(harness, cancellationToken);
        string atTheLimit = await ReportedCapacityAsync(harness, cancellationToken);
        AcmeResponse refused = await client.NewOrderAsync(NewOrderPayload, cancellationToken);

        // The sweep takes a thousand rows of each table a cycle, so it takes a few cycles; the
        // engine then deallocates the emptied pages in the background.
        for (int cycle = 0; cycle < 20 && await OrdersLeftAsync(harness, cancellationToken) > issuances - swept; cycle++)
        {
            Assert.True((await harness.RunBackgroundCycleAsync(cancellationToken)).Succeeded);
        }

        int ordersLeft = await OrdersLeftAsync(harness, cancellationToken);
        int recordsLeft = await RecordsLeftAsync(harness, cancellationToken);
        var waited = Stopwatch.StartNew();
        string reported = await ReportedCapacityAsync(harness, cancellationToken);
        while (!reported.Contains(""""level":"normal"""", StringComparison.Ordinal) && waited.Elapsed < s_deallocationTimeout)
        {
            await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken);
            Assert.True((await harness.RunBackgroundCycleAsync(cancellationToken)).Succeeded);
            reported = await ReportedCapacityAsync(harness, cancellationToken);
        }

        long cleared = await UsedBytesAsync(harness, cancellationToken);
        AcmeResponse placed = await client.NewOrderAsync(NewOrderPayload, cancellationToken);

        Assert.Contains(""""level":"full"""", atTheLimit, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, refused.StatusCode);
        Assert.Equal(issuances - swept, ordersLeft);
        Assert.Equal(issuances - swept, recordsLeft);
        Assert.True(
            cleared < LimitBytes * 0.8,
            $"Filled to {full} bytes against a limit of {LimitBytes}, the sweep deleted {swept} of {issuances} issuances, " +
            $"and {cleared} bytes are still in use after {waited.Elapsed.TotalSeconds:F0} s: {reported}");
        Assert.Contains(""""status":"healthy","level":"normal"""", reported, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.Created, placed.StatusCode);
    }

    /// <summary>Enough Issuance Records that their cached chains fill a few hundred pages.</summary>
    private const int CachedIssuances = 2000;

    [Fact]
    public async Task Discarding_the_cached_chains_gives_their_pages_back()
    {
        Assert.SkipWhen(TestDatabaseConnection.SqlServer is null, "Set " + TestDatabaseConnection.SqlServerVariable + " to run against SQL Server.");
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer"))
            .WithDatabaseMeasuredByTheEngine();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(cancellationToken);

        // The cache sweep keeps the Issuance Records and discards their chains. A chain held in the
        // record's own row would shrink that row and empty no page; in a table of its own,
        // clustered on when each chain falls due, the sweep deletes whole rows from the first
        // pages, and those pages go back to the engine.
        for (int first = 0; first < CachedIssuances; first += IssuancesPerBatch)
        {
            await IssueAsync(harness, client.AccountId, harness.Clock.GetUtcNow().UtcDateTime.AddHours(-1), first, IssuancesPerBatch, cancellationToken);
        }

        long cached = await UsedBytesAsync(harness, cancellationToken);
        harness.Clock.Advance(TimeSpan.FromDays(8));
        for (int cycle = 0; cycle < 10 && await CachesLeftAsync(harness, cancellationToken) > 0; cycle++)
        {
            Assert.True((await harness.RunBackgroundCycleAsync(cancellationToken)).Succeeded);
        }

        int cachesLeft = await CachesLeftAsync(harness, cancellationToken);
        int recordsLeft = await RecordsLeftAsync(harness, cancellationToken);
        long expected = cached - (CachedIssuances * 1000L);
        var waited = Stopwatch.StartNew();
        long discarded = await UsedBytesAsync(harness, cancellationToken);
        while (discarded > expected && waited.Elapsed < s_deallocationTimeout)
        {
            await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken);
            discarded = await UsedBytesAsync(harness, cancellationToken);
        }

        Assert.Equal(0, cachesLeft);
        Assert.Equal(CachedIssuances, recordsLeft);
        Assert.True(
            discarded <= expected,
            $"{CachedIssuances} Issuance Records took {cached} bytes with their chains cached, and {discarded} bytes " +
            $"{waited.Elapsed.TotalSeconds:F0} s after the chains were discarded; at least a kilobyte each should have gone.");
    }

    private static async Task<int> CachesLeftAsync(AcmeServerHarness harness, CancellationToken cancellationToken)
    {
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();

        return await scope.ServiceProvider.GetRequiredService<AcmeDbContext>().CachedChains.CountAsync(cancellationToken);
    }

    /// <summary>
    /// Writes issuances the way the ACME Server leaves them: an Order of one Identifier, valid,
    /// with its valid Authorization and two Challenges, and the Issuance Record with its chain
    /// still cached, under random identifiers as the ACME Server gives them. Issuance number n is
    /// written n seconds after <paramref name="from"/>; its certificate runs for a day if it is
    /// already past its retention, and for a year otherwise.
    /// </summary>
    private static async Task IssueAsync(
        AcmeServerHarness harness,
        string accountId,
        DateTime from,
        int first,
        int count,
        CancellationToken cancellationToken)
    {
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();
        AcmeDbContext database = scope.ServiceProvider.GetRequiredService<AcmeDbContext>();
        DateTime now = harness.Clock.GetUtcNow().UtcDateTime;
        ChainCertificate[] chain = [ChainCertificate.Of([0x30, 0x01, 0x01]), ChainCertificate.Of([0x30, 0x01, 0x02])];

        for (int n = first; n < first + count; n++)
        {
            DateTime created = from.AddSeconds(n);
            bool swept = created < now.AddDays(-30);
            Identifier[] identifiers = [new(IdentifierType.Dns, $"host-{n}.example.test")];
            string id = n.ToString("D8", CultureInfo.InvariantCulture);

            Authorization authorization = new()
            {
                Id = OpaqueIdentifier.New(),
                AccountId = accountId,
                IdentifierType = identifiers[0].Type,
                IdentifierValue = identifiers[0].Value,
                Status = AuthorizationStatus.Valid,
                CreatedAtUtc = created,
                ExpiresAtUtc = created + Authorization.ValidLifetime,
            };
            Challenge validated = new()
            {
                Id = OpaqueIdentifier.New(),
                AuthorizationId = authorization.Id,
                Type = "http-01",
                Token = Challenge.NewToken(),
                CreatedAtUtc = created,
            };
            validated.Succeed(created);
            authorization.Challenges.Add(validated);
            authorization.Challenges.Add(new Challenge
            {
                Id = OpaqueIdentifier.New(),
                AuthorizationId = authorization.Id,
                Type = "dns-01",
                Token = Challenge.NewToken(),
                CreatedAtUtc = created,
            });

            IssuanceRecord record = new()
            {
                Id = OpaqueIdentifier.New(),
                OrderId = OpaqueIdentifier.New(),
                AccountId = accountId,
                Identifiers = Identifier.Join(identifiers),
                IdentifierSetHash = Identifier.SetHash(identifiers),
                CertificationAuthorityName = "CONTOSO-ISSUING-CA",
                CertificateTemplateName = "AcmeWebServer",
                CertificateTemplateOid = "1.3.6.1.4.1.311.21.8.1000.1",
                TemplateRevision = 100,
                TemplateOverlapPeriod = TimeSpan.FromDays(42),
                RenewalWindowOpensAtUtc = swept ? created.AddHours(12) : created.AddYears(1).AddDays(-42),
                KeyAlgorithmOid = "1.2.840.10045.2.1 on curve 1.2.840.10045.3.1.7",
                RsaKeySize = 0,
                RequestedExtendedKeyUsages = "1.3.6.1.5.5.7.3.1",
                ProfileNamed = false,
                ConfigurationString = AcmeServerHarness.ConfigurationStringOf("CONTOSO-ISSUING-CA"),
                RequestId = n,
                SerialNumber = Hash("serial", id)[..38],
                IssuerKeyIdentifier = Hash("issuer", "CONTOSO-ISSUING-CA")[..40],
                CertificateThumbprint = Hash("certificate", id),
                CsrHash = Hash("csr", id).ToLowerInvariant(),
                IssuedAtUtc = created,
                NotAfterUtc = swept ? created.AddDays(1) : created.AddYears(1),
            };

            Order order = new()
            {
                Id = record.OrderId,
                AccountId = accountId,
                IdentifierSetHash = record.IdentifierSetHash,
                CertificateTemplateName = record.CertificateTemplateName,
                CertificateTemplateOid = record.CertificateTemplateOid,
                CreatedAtUtc = created,
                ExpiresAtUtc = created + Order.Lifetime,
            };
            order.Authorizations.Add(authorization);
            order.BeginSubmission(record.CsrHash, record.CertificationAuthorityName, created);
            order.Issue(record.Id);

            database.Orders.Add(order);
            database.IssuanceRecords.Add(record);
            database.CachedChains.Add(CachedChain.Of(record, RandomNumberGenerator.GetBytes(1200), chain, TimeSpan.FromDays(7)));
        }

        await database.SaveChangesAsync(cancellationToken);
    }

    private static string Hash(string kind, string id) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(kind + "-" + id)));

    /// <summary>What the engine reports in use, the measurement the gate makes.</summary>
    private static async Task<long> UsedBytesAsync(AcmeServerHarness harness, CancellationToken cancellationToken)
    {
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();

        return (await scope.ServiceProvider.GetRequiredService<IDatabaseSizeProbe>().MeasureAsync(cancellationToken)).UsedBytes;
    }

    /// <summary>Runs the capacity measurement of the background cycle and nothing else.</summary>
    private static async Task MeasureAsync(AcmeServerHarness harness, CancellationToken cancellationToken)
    {
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();

        await scope.ServiceProvider
            .GetServices<IBackgroundWorkUnit>()
            .Single(unit => unit.Name == "Database capacity")
            .RunAsync(cancellationToken);
    }

    private static async Task<string> ReportedCapacityAsync(AcmeServerHarness harness, CancellationToken cancellationToken)
    {
        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, cancellationToken);

        return RawJson.Raw(ready.Body, "database");
    }

    private static async Task<int> OrdersLeftAsync(AcmeServerHarness harness, CancellationToken cancellationToken)
    {
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();

        return await scope.ServiceProvider.GetRequiredService<AcmeDbContext>().Orders.CountAsync(cancellationToken);
    }

    private static async Task<int> RecordsLeftAsync(AcmeServerHarness harness, CancellationToken cancellationToken)
    {
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();

        return await scope.ServiceProvider.GetRequiredService<AcmeDbContext>().IssuanceRecords.CountAsync(cancellationToken);
    }
}
