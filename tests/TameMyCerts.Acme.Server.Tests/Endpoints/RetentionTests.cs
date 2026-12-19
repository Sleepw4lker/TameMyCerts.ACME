using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Retention;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// Retention derived from purpose (ADR 0021), as a client observes it: a resource is there until
/// nothing can refer to it any more, and gone once the sweep in the background cycle has run.
/// Nonces for an hour; an invalid Order a day after it went invalid, any other Order until terminal plus the reuse
/// window; Issuance Records until the certificate's expiry plus a grace period; Accounts once they
/// hold nothing and have been silent for the dormancy period.
/// </summary>
public sealed class RetentionTests
{
    private const string DnsName = "www.example.test";
    private const string RevokeCertUrl = AcmeServerHarness.BaseUrl + "/acme/revoke-cert";
    private const string RenewalInformationUrl = AcmeServerHarness.BaseUrl + "/acme/renewal-info/";

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    [Fact]
    public async Task An_abandoned_Order_and_the_Authorization_it_held_are_swept_a_day_after_the_Order_went_invalid()
    {
        // The Authorization is pending for two hours and the Order is invalid from then, still
        // readable for a day so that a client can read why. Then the sweep takes it, and the
        // expired Authorization nothing holds any more goes with it. The Account stays.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.NewOrderAsync(
            """{"identifiers":[{"type":"dns","value":"www.example.test"}]}""",
            TestContext.Current.CancellationToken);
        string authorizationUrl = RawJson.Strings(order.Body, "authorizations").Single();
        string challengeUrl = AcmeTestClient.ChallengeOf(
            (await client.PostAsync(authorizationUrl, "", TestContext.Current.CancellationToken)).Body, "http-01").Url;

        harness.Clock.Advance(TimeSpan.FromHours(26) - TimeSpan.FromSeconds(1));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse stillThere = await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromSeconds(1));
        BackgroundCycleReport sweep = await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse orderGone = await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken);
        AcmeResponse authorizationGone = await client.PostAsync(authorizationUrl, "", TestContext.Current.CancellationToken);
        AcmeResponse challengeGone = await client.PostAsync(challengeUrl, "", TestContext.Current.CancellationToken);
        AcmeResponse orders = await client.PostAsync(client.AccountUrl + "/orders", "", TestContext.Current.CancellationToken);
        AcmeResponse account = await client.PostAsync(client.AccountUrl!, "", TestContext.Current.CancellationToken);

        Assert.StartsWith("""{"status":"invalid",""", stillThere.Body);
        Assert.True(sweep.Succeeded);
        Assert.Contains(sweep.Outcomes, outcome => outcome.Name == "Retention");
        Assert.Equal(HttpStatusCode.NotFound, orderGone.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, authorizationGone.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, challengeGone.StatusCode);
        Assert.Equal("""{"orders":[]}""", orders.Body);
        Assert.Equal(HttpStatusCode.OK, account.StatusCode);
    }

    [Fact]
    public async Task A_reused_Authorization_outlives_the_Order_that_is_swept_first_for_as_long_as_another_Order_holds_it()
    {
        // Proved on day 0 and held by a first Order, reused on day 6 by a second Order that also
        // names a new, pending name. The second Order is invalid from two hours later and goes a
        // day after that, on day 7; the first is invalid from day 7, when the Authorization
        // expires, and goes on day 8. The Authorization, expired since day 7, stays while the
        // first Order holds it and goes with it.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge challenge = await client.ProveControlOverHttpAsync(harness, DnsName, TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromDays(6));
        // One more name, or the first Order, still open, would be handed back (ADR 0077).
        AcmeResponse second = await client.NewOrderAsync(
            """{"identifiers":[{"type":"dns","value":"www.example.test"},{"type":"dns","value":"other.example.test"}]}""",
            TestContext.Current.CancellationToken);
        Assert.Contains(challenge.AuthorizationUrl!, RawJson.Strings(second.Body, "authorizations"));

        harness.Clock.Advance(TimeSpan.FromHours(36));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse secondGone = await client.PostAsync(second.Location!, "", TestContext.Current.CancellationToken);
        AcmeResponse firstStillThere = await client.PostAsync(challenge.OrderUrl!, "", TestContext.Current.CancellationToken);
        AcmeResponse stillHeld = await client.PostAsync(challenge.AuthorizationUrl!, "", TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromHours(13));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse firstGone = await client.PostAsync(challenge.OrderUrl!, "", TestContext.Current.CancellationToken);
        AcmeResponse authorizationGone = await client.PostAsync(challenge.AuthorizationUrl!, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, secondGone.StatusCode);
        Assert.Equal(HttpStatusCode.OK, firstStillThere.StatusCode);
        Assert.Contains("\"status\":\"expired\"", stillHeld.Body);
        Assert.Equal(HttpStatusCode.NotFound, firstGone.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, authorizationGone.StatusCode);
    }

    [Fact]
    public async Task An_Issuance_Record_is_swept_thirty_days_after_its_certificate_expired_and_the_Account_outlives_it()
    {
        // Until then the certificate is still served — from the Certification Authority, the
        // cache being long gone — revocation still finds it, and renewal information still
        // answers. Afterwards all three answer 404: the certificate cannot usefully be revoked
        // any more, and the record's purpose has ended. The certificate expires on
        // 2027-03-01T12:00:00Z.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await client.ObtainCertificateAsync(harness, key, TestContext.Current.CancellationToken, DnsName);
        string certificateUrl = await client.CertificateUrlAsync(TestContext.Current.CancellationToken);
        string certificateId = AcmeTestClient.CertificateIdOf(certificate);

        harness.Clock.Advance(new DateTime(2027, 3, 31, 12, 0, 0, DateTimeKind.Utc) - harness.Clock.GetUtcNow().UtcDateTime - TimeSpan.FromSeconds(1));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse stillServed = await client.PostAsync(certificateUrl, "", TestContext.Current.CancellationToken);
        AcmeResponse stillAdvised = await client.GetAsync(RenewalInformationUrl + certificateId, TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromSeconds(1));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse certificateGone = await client.PostAsync(certificateUrl, "", TestContext.Current.CancellationToken);
        AcmeResponse adviceGone = await client.GetAsync(RenewalInformationUrl + certificateId, TestContext.Current.CancellationToken);
        AcmeResponse revocationRefused = await client.PostAsync(
            RevokeCertUrl,
            $$"""{"certificate":"{{Base64Url.EncodeToString(certificate.RawData)}}"}""",
            TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromDays(1));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse account = await client.PostAsync(client.AccountUrl!, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, stillServed.StatusCode);
        Assert.Equal(HttpStatusCode.OK, stillAdvised.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, certificateGone.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, adviceGone.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, revocationRefused.StatusCode);
        Assert.Equal(HttpStatusCode.OK, account.StatusCode);
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);
    }

    [Fact]
    public async Task Expired_nonces_are_swept_and_live_ones_are_not()
    {
        // The one table a malfunction can grow without bound (ADR 0021), so what the sweep leaves
        // is looked at directly: nothing older than an hour, and everything younger.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.NewNonceAsync(TestContext.Current.CancellationToken);
        await client.NewNonceAsync(TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromHours(1));
        string live = await client.NewNonceAsync(TestContext.Current.CancellationToken);
        DateTime now = harness.Clock.GetUtcNow().UtcDateTime;

        int expiredBefore = await CountNoncesAsync(harness, nonce => nonce.ExpiresAtUtc <= now);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        int expiredAfter = await CountNoncesAsync(harness, nonce => nonce.ExpiresAtUtc <= now);
        int liveAfter = await CountNoncesAsync(harness, nonce => nonce.Value == live);

        Assert.Equal(2, expiredBefore);
        Assert.Equal(0, expiredAfter);
        Assert.Equal(1, liveAfter);
    }

    [Fact]
    public async Task A_backlog_of_expired_nonces_larger_than_one_batch_is_drained_in_one_cycle()
    {
        // Many addresses, each within its own nonce limit, together issue more than one batch a
        // cycle (#815), so the sweep repeats the batch until one comes back short.
        using AcmeServerHarness harness = Harness();
        DateTime now = harness.Clock.GetUtcNow().UtcDateTime;
        int backlog = (2 * NonceStore.RetentionBatchSize) + 1;
        await AddExpiredNoncesAsync(harness, now, backlog);

        BackgroundCycleReport sweep = await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        int left = await CountNoncesAsync(harness, nonce => nonce.ExpiresAtUtc <= now);

        Assert.True(sweep.Succeeded);
        Assert.Equal(0, left);
    }

    [Fact]
    public async Task A_batch_larger_than_its_size_for_the_rows_tied_with_its_last_one_does_not_end_the_drain()
    {
        // A batch takes every row as old as its last one (ADR 0021), so one more than a batch of
        // nonces expiring at one moment go in one batch that comes back larger than the batch
        // size: a batch that full is not the short one that ends the drain, and the nonce that
        // expired after them goes in the same cycle.
        using AcmeServerHarness harness = Harness();
        DateTime now = harness.Clock.GetUtcNow().UtcDateTime;
        await using (AsyncServiceScope scope = harness.Services.CreateAsyncScope())
        {
            AcmeDbContext database = scope.ServiceProvider.GetRequiredService<AcmeDbContext>();
            database.Nonces.AddRange(Enumerable.Range(1, NonceStore.RetentionBatchSize + 2).Select(index => new Domain.Nonces.Nonce
            {
                Value = index.ToString("x32", System.Globalization.CultureInfo.InvariantCulture),
                ExpiresAtUtc = index > NonceStore.RetentionBatchSize + 1 ? now - TimeSpan.FromSeconds(1) : now - TimeSpan.FromMinutes(1),
            }));
            await database.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        BackgroundCycleReport sweep = await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        Assert.True(sweep.Succeeded);
        Assert.Equal(0, await CountNoncesAsync(harness, nonce => nonce.ExpiresAtUtc <= now));
    }

    [Fact]
    public async Task A_backlog_of_expired_Authorizations_larger_than_one_batch_is_drained_in_one_cycle_too()
    {
        // A batch of Authorizations is small, since each takes its Challenges with it, so the
        // other tables are drained the way the nonces are rather than a batch a cycle.
        using AcmeServerHarness harness = Harness();
        DateTime now = harness.Clock.GetUtcNow().UtcDateTime;
        int backlog = (2 * AuthorizationStore.RetentionBatchSize) + 1;
        await using (AsyncServiceScope scope = harness.Services.CreateAsyncScope())
        {
            AcmeDbContext database = scope.ServiceProvider.GetRequiredService<AcmeDbContext>();
            database.Accounts.Add(new Domain.Accounts.Account
            {
                Id = "account-1",
                Thumbprint = TameMyCerts.Acme.Tests.TestHashes.Base64Url("thumbprint-1"),
                PublicKey = "{}",
                CreatedAtUtc = now,
                LastSeenAtUtc = now,
            });
            database.Authorizations.AddRange(Enumerable.Range(1, backlog).Select(age => new Domain.Orders.Authorization
            {
                Id = age.ToString("x32", System.Globalization.CultureInfo.InvariantCulture),
                AccountId = "account-1",
                IdentifierType = Domain.Orders.IdentifierType.Dns,
                IdentifierValue = $"host{age}.example.test",
                CreatedAtUtc = now - Domain.Orders.Authorization.PendingLifetime - TimeSpan.FromSeconds(age),
                ExpiresAtUtc = now - TimeSpan.FromSeconds(age),
            }));
            await database.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        BackgroundCycleReport sweep = await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        int left;
        await using (AsyncServiceScope scope = harness.Services.CreateAsyncScope())
        {
            left = await scope.ServiceProvider.GetRequiredService<AcmeDbContext>().Authorizations
                .CountAsync(TestContext.Current.CancellationToken);
        }

        Assert.True(sweep.Succeeded);
        Assert.Equal(0, left);
    }

    [Fact]
    public async Task The_nonce_drain_stops_at_its_time_budget_and_leaves_the_youngest_for_the_next_cycle()
    {
        // The work unit is driven directly with a clock of its own that moves six seconds each
        // time it is read: the first batch ends inside the ten-second budget, the second after it.
        using AcmeServerHarness harness = Harness();
        DateTime now = harness.Clock.GetUtcNow().UtcDateTime;
        int batch = NonceStore.RetentionBatchSize;
        await AddExpiredNoncesAsync(harness, now, 3 * batch);
        FakeTimeProvider steppingClock = new(harness.Clock.GetUtcNow()) { AutoAdvanceAmount = TimeSpan.FromSeconds(6) };

        await using (AsyncServiceScope scope = harness.Services.CreateAsyncScope())
        {
            RetentionSweepWorkUnit sweep = ActivatorUtilities.CreateInstance<RetentionSweepWorkUnit>(scope.ServiceProvider, steppingClock);
            await sweep.RunAsync(TestContext.Current.CancellationToken);
        }

        int left = await CountNoncesAsync(harness, nonce => nonce.ExpiresAtUtc <= now);
        int youngestLeft = await CountNoncesAsync(harness, nonce => nonce.ExpiresAtUtc > now - TimeSpan.FromSeconds(batch + 1));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        int leftAfterNextCycle = await CountNoncesAsync(harness, nonce => nonce.ExpiresAtUtc <= now);

        Assert.Equal(batch, left);
        Assert.Equal(batch, youngestLeft);
        Assert.Equal(0, leftAfterNextCycle);
    }

    [Fact]
    public async Task A_drain_that_has_used_up_its_time_budget_exactly_stops()
    {
        // Each read of the timestamp is the whole budget later than the one before, so the budget
        // is used up exactly when the first batch comes back full.
        using AcmeServerHarness harness = Harness();
        DateTime now = harness.Clock.GetUtcNow().UtcDateTime;
        int batch = NonceStore.RetentionBatchSize;
        await AddExpiredNoncesAsync(harness, now, 2 * batch);
        SteppingTimestamps clock = new(harness.Clock.GetUtcNow(), RetentionSweepWorkUnit.DrainBudget);

        await using (AsyncServiceScope scope = harness.Services.CreateAsyncScope())
        {
            RetentionSweepWorkUnit sweep = ActivatorUtilities.CreateInstance<RetentionSweepWorkUnit>(scope.ServiceProvider, clock);
            await sweep.RunAsync(TestContext.Current.CancellationToken);
        }

        Assert.Equal(batch, await CountNoncesAsync(harness, nonce => nonce.ExpiresAtUtc <= now));
    }

    [Fact]
    public async Task A_sweep_that_deleted_something_writes_one_Debug_line_saying_what_and_one_that_deleted_nothing_writes_none()
    {
        // The cycles of the abandoned Order above: first only the nonces have outlived their
        // purpose, a second later the Order and the Authorization it held, and then nothing.
        using AcmeServerHarness harness = Harness().WithSetting("Logging:LogLevel:Default", "Debug");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await client.NewOrderAsync("""{"identifiers":[{"type":"dns","value":"www.example.test"}]}""", TestContext.Current.CancellationToken);

        harness.Clock.Advance(TimeSpan.FromHours(26) - TimeSpan.FromSeconds(1));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromSeconds(1));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        string[] swept = SweptLines(harness);
        Assert.Equal(2, swept.Length);
        Assert.Matches("^Retention swept [1-9][0-9]* nonces, 0 Orders, 0 Authorizations, 0 Issuance Records and 0 Dormant Accounts that had outlived their purpose[.]$", swept[0]);
        Assert.Equal(
            "Retention swept 0 nonces, 1 Orders, 1 Authorizations, 0 Issuance Records and 0 Dormant Accounts that had outlived their purpose.",
            swept[1]);
    }

    [Fact]
    public async Task A_sweep_that_deleted_only_an_Issuance_Record_writes_its_line_too()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Logging:LogLevel:Default", "Debug");
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        await client.ObtainCertificateAsync(harness, key, TestContext.Current.CancellationToken, DnsName);
        harness.Clock.Advance(new DateTime(2027, 3, 31, 12, 0, 0, DateTimeKind.Utc) - harness.Clock.GetUtcNow().UtcDateTime - TimeSpan.FromSeconds(1));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        int before = SweptLines(harness).Length;

        harness.Clock.Advance(TimeSpan.FromSeconds(1));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        Assert.Equal(
            "Retention swept 0 nonces, 0 Orders, 0 Authorizations, 1 Issuance Records and 0 Dormant Accounts that had outlived their purpose.",
            Assert.Single(SweptLines(harness).Skip(before)));
    }

    [Fact]
    public async Task A_sweep_that_deleted_only_a_Dormant_Account_writes_its_line_too()
    {
        // The day before the Account comes due, its nonces have long outlived their purpose and
        // go; the day after, the Account is all there is left to delete.
        var dormancy = TimeSpan.FromDays(730);
        using AcmeServerHarness harness = Harness().WithSetting("Logging:LogLevel:Default", "Debug");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        harness.Clock.Advance(dormancy - TimeSpan.FromDays(1));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        int before = SweptLines(harness).Length;

        harness.Clock.Advance(TimeSpan.FromDays(1) + TimeSpan.FromSeconds(1));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        Assert.Equal(
            "Retention swept 0 nonces, 0 Orders, 0 Authorizations, 0 Issuance Records and 1 Dormant Accounts that had outlived their purpose.",
            Assert.Single(SweptLines(harness).Skip(before)));
    }

    private static string[] SweptLines(AcmeServerHarness harness) =>
        [.. harness.Log.Entries
            .Where(entry => entry.Category == typeof(RetentionSweepWorkUnit).FullName)
            .Select(entry => entry.Message)];

    /// <summary>A clock whose every timestamp is one step after the one read before it, from zero.</summary>
    private sealed class SteppingTimestamps(DateTimeOffset now, TimeSpan step) : TimeProvider
    {
        private long _next;

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override DateTimeOffset GetUtcNow() => now;

        public override long GetTimestamp()
        {
            long timestamp = _next;
            _next += step.Ticks;

            return timestamp;
        }
    }

    private static async Task AddExpiredNoncesAsync(AcmeServerHarness harness, DateTime now, int count)
    {
        // Expired a second apart, the youngest a second ago, so that oldest first is observable.
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();
        AcmeDbContext database = scope.ServiceProvider.GetRequiredService<AcmeDbContext>();
        database.Nonces.AddRange(Enumerable.Range(1, count).Select(age => new Domain.Nonces.Nonce
        {
            Value = age.ToString("x32", System.Globalization.CultureInfo.InvariantCulture),
            ExpiresAtUtc = now - TimeSpan.FromSeconds(age),
        }));
        await database.SaveChangesAsync(TestContext.Current.CancellationToken);
    }

    private static async Task<int> CountNoncesAsync(
        AcmeServerHarness harness,
        System.Linq.Expressions.Expression<Func<Domain.Nonces.Nonce, bool>> predicate)
    {
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();

        return await scope.ServiceProvider.GetRequiredService<AcmeDbContext>().Nonces
            .CountAsync(predicate, TestContext.Current.CancellationToken);
    }
}
