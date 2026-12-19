using Microsoft.EntityFrameworkCore;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Renewal;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Persistence.Tests.Stores;

/// <summary>
/// The sweep's view of Issuance Records: the ones whose cached chain has outlived the Order's
/// lifetime, oldest first and in batches (ADR 0021), so that no cycle holds a long transaction.
/// </summary>
public sealed class IssuanceRecordStoreTests : IDisposable
{
    private static readonly DateTime s_noon = new(2026, 3, 1, 12, 0, 0, DateTimeKind.Utc);

    private readonly TestDatabase _database = new();

    public void Dispose() => _database.Dispose();

    private IssuanceRecordStore Store() => new(_database.NewContext(), _database.Options());

    private async Task SeedAsync(params (string Id, DateTime IssuedAtUtc, bool Cached)[] records)
    {
        IssuanceRecordStore store = Store();

        foreach ((string id, DateTime issuedAtUtc, bool cached) in records)
        {
            IssuanceRecord record = Record(id, issuedAtUtc);
            store.Add(record);

            if (cached)
            {
                store.Add(CachedChain.Of(record, [0x30, 0x00], [ChainCertificate.Of([0x30, 0x01])], TameMyCerts.Acme.Domain.Orders.Order.Lifetime));
            }
        }

        await store.SaveAsync(TestContext.Current.CancellationToken);
    }

    private static IssuanceRecord Record(
        string id,
        DateTime issuedAtUtc,
        string accountId = "account-1",
        string certificateTemplateOid = "1.3.6.1.4.1.311.21.8.1000.1",
        string keyAlgorithmOid = "1.2.840.10045.2.1 on curve 1.2.840.10045.3.1.7",
        int rsaKeySize = 0) => new()
        {
            Id = id,
            OrderId = "order-" + id,
            AccountId = accountId,
            CertificationAuthorityName = "CONTOSO-ISSUING-CA",
            Identifiers = "dns:www.example.test",
            IdentifierSetHash = TestHashes.LowercaseHex("set-" + id.Split(':')[0]),
            CertificateTemplateName = "AcmeWebServer",
            CertificateTemplateOid = certificateTemplateOid,
            TemplateRevision = 1,
            TemplateOverlapPeriod = TimeSpan.FromDays(42),
            RenewalWindowOpensAtUtc = issuedAtUtc.AddYears(1).AddDays(-42),
            KeyAlgorithmOid = keyAlgorithmOid,
            RsaKeySize = rsaKeySize,
            RequestedExtendedKeyUsages = "",
            ProfileNamed = false,
            ConfigurationString = "ca.example.test\\CONTOSO-ISSUING-CA",
            RequestId = 4711,
            SerialNumber = "1A" + id,
            CertificateThumbprint = TestHashes.UppercaseHex("thumbprint-" + id),
            CsrHash = TestHashes.LowercaseHex("csr-" + id),
            IssuedAtUtc = issuedAtUtc,
            NotAfterUtc = issuedAtUtc.AddYears(1),
        };

    [Fact]
    public async Task Whether_a_record_is_stored_is_the_database_s_answer_and_not_what_the_request_s_context_holds()
    {
        // What settles whether a save that threw had committed: a record the request's context has
        // staged, or still holds after a save it was told failed, says nothing about the database.
        await SeedAsync(("saved", s_noon, Cached: false));
        IssuanceRecordStore store = Store();
        store.Add(Record("staged", s_noon));

        Assert.True(await store.IsStoredAsync("saved", TestContext.Current.CancellationToken));
        Assert.False(await store.IsStoredAsync("staged", TestContext.Current.CancellationToken));
        Assert.False(await store.IsStoredAsync("absent", TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task The_cache_sweep_deletes_the_cached_chains_that_fell_due_oldest_first_in_batches_and_keeps_the_records()
    {
        await SeedAsync(
            ("newest", s_noon.AddDays(-7).AddSeconds(1), Cached: true),
            ("oldest", s_noon.AddDays(-9), Cached: true),
            ("middle", s_noon.AddDays(-8), Cached: true),
            ("due", s_noon.AddDays(-7), Cached: true),
            ("swept", s_noon.AddDays(-10), Cached: false));

        int firstBatch = await Store().DeleteCachedChainsDueBeforeAsync(s_noon, limit: 2, TestContext.Current.CancellationToken);
        IReadOnlyList<string> afterFirst = await CachedAsync();
        int secondBatch = await Store().DeleteCachedChainsDueBeforeAsync(s_noon, limit: 2, TestContext.Current.CancellationToken);
        int nothingLeft = await Store().DeleteCachedChainsDueBeforeAsync(s_noon, limit: 2, TestContext.Current.CancellationToken);

        Assert.Equal(2, firstBatch);
        Assert.Equal(["due", "newest"], afterFirst);
        Assert.Equal(1, secondBatch);
        Assert.Equal(0, nothingLeft);
        Assert.Equal(["newest"], await CachedAsync());
        Assert.Equal(5, (await RemainingAsync()).Count);
    }

    [Fact]
    public async Task A_cached_chain_is_kept_for_the_Orders_lifetime_from_issuance()
    {
        await SeedAsync(("record", s_noon, Cached: true), ("other", s_noon, Cached: false));

        CachedChain cachedChain = (await Store().FindCachedChainAsync("record", TestContext.Current.CancellationToken))!;
        CachedChain? none = await Store().FindCachedChainAsync("other", TestContext.Current.CancellationToken);

        Assert.Equal("record", cachedChain.IssuanceRecordId);
        Assert.Equal(s_noon.AddDays(7), cachedChain.CachedUntilUtc);
        Assert.Equal([0x30, 0x00], cachedChain.Certificate);
        Assert.Equal(ChainCertificate.Of([0x30, 0x01]).Thumbprint, cachedChain.ChainCertificateThumbprints);
        Assert.Null(none);
    }

    [Fact]
    public async Task The_sweep_deletes_the_records_of_certificates_expired_for_the_grace_period_oldest_first_in_batches()
    {
        // Retention derived from purpose (ADR 0021): revocation and renewal information both stop
        // mattering at expiry, and thirty days later the record has nothing left to serve.
        // Records are seeded a year before their notAfter.
        await SeedAsync(
            ("live", s_noon.AddYears(-1).AddDays(-29), Cached: false),
            ("oldest", s_noon.AddYears(-1).AddDays(-60), Cached: false),
            ("middle", s_noon.AddYears(-1).AddDays(-45), Cached: false),
            ("due", s_noon.AddYears(-1).AddDays(-30), Cached: true));
        DateTime cutoff = s_noon - IssuanceRecord.RetentionAfterExpiry;

        int firstBatch = await Store().DeleteExpiredBeforeAsync(cutoff, limit: 2, TestContext.Current.CancellationToken);
        IReadOnlyList<string> afterFirst = await RemainingAsync();
        int secondBatch = await Store().DeleteExpiredBeforeAsync(cutoff, limit: 2, TestContext.Current.CancellationToken);
        int nothingLeft = await Store().DeleteExpiredBeforeAsync(cutoff, limit: 2, TestContext.Current.CancellationToken);

        Assert.Equal(2, firstBatch);
        Assert.Equal(["due", "live"], afterFirst);
        Assert.Equal(1, secondBatch);
        Assert.Equal(0, nothingLeft);
        Assert.Equal(["live"], await RemainingAsync());
        Assert.Empty(await CachedAsync());
    }

    [Fact]
    public async Task A_record_the_retention_sweep_deletes_takes_its_cached_chain_with_it()
    {
        // The sweep deletes records without loading them, so it is the database's cascade that
        // takes the chain still cached for one of them, which a cache period as long as the
        // certificate's lifetime leaves.
        await SeedAsync(("expired", s_noon.AddYears(-1).AddDays(-31), Cached: true), ("live", s_noon, Cached: true));

        int deleted = await Store().DeleteExpiredBeforeAsync(s_noon - IssuanceRecord.RetentionAfterExpiry, limit: 10, TestContext.Current.CancellationToken);

        Assert.Equal(1, deleted);
        Assert.Equal(["live"], await CachedAsync());
    }

    [Fact]
    public async Task The_issuances_of_one_Identifier_set_since_a_moment_are_listed_oldest_first_whichever_record_they_are()
    {
        // Ids before the colon share an Identifier set (see SeedAsync).
        await SeedAsync(
            ("dup:newest", s_noon.AddDays(-1), Cached: false),
            ("dup:oldest", s_noon.AddDays(-6), Cached: false),
            ("dup:edge", s_noon.AddDays(-7), Cached: false),
            ("dup:outside", s_noon.AddDays(-7).AddSeconds(-1), Cached: false),
            ("other", s_noon.AddDays(-2), Cached: false));

        IReadOnlyList<DateTime> issued = await Store()
            .IssuedSinceAsync(TestHashes.LowercaseHex("set-dup"), s_noon.AddDays(-7), TestContext.Current.CancellationToken);

        Assert.Equal([s_noon.AddDays(-7), s_noon.AddDays(-6), s_noon.AddDays(-1)], issued);
    }

    [Fact]
    public async Task A_renewal_finds_the_Account_s_most_recent_record_of_the_Identifier_set_that_has_granted_no_exemption()
    {
        // Ids before the colon share an Identifier set (see SeedAsync).
        IssuanceRecordStore store = Store();
        IssuanceRecord granted = Record("ren:granted", s_noon.AddHours(-1));
        granted.GrantRenewalExemption(s_noon);
        store.Add(granted);
        store.Add(Record("ren:otherAccount", s_noon, accountId: "account-2"));
        store.Add(Record("ren:chosen", s_noon.AddHours(-2)));
        store.Add(Record("ren:older", s_noon.AddDays(-1)));
        store.Add(Record("other", s_noon));
        await store.SaveAsync(TestContext.Current.CancellationToken);

        IssuanceRecord? found = await Store()
            .FindRenewableAsync("account-1", TestHashes.LowercaseHex("set-ren"), s_noon - IssuanceRecord.RenewableAfterExpiry, TestContext.Current.CancellationToken);
        IssuanceRecord? none = await Store()
            .FindRenewableAsync("account-3", TestHashes.LowercaseHex("set-ren"), s_noon - IssuanceRecord.RenewableAfterExpiry, TestContext.Current.CancellationToken);

        Assert.Equal("ren:chosen", found?.Id);
        Assert.Null(none);
    }

    [Fact]
    public async Task A_renewal_finds_a_record_whose_certificate_expired_up_to_but_not_including_thirty_days_ago()
    {
        // Records are seeded a year before their notAfter.
        await SeedAsync(
            ("edge", s_noon.AddYears(-1).AddDays(-30), Cached: false),
            ("live", s_noon.AddYears(-1).AddDays(-30).AddSeconds(1), Cached: false));
        DateTime expiresAfter = s_noon - IssuanceRecord.RenewableAfterExpiry;

        IssuanceRecord? edge = await Store()
            .FindRenewableAsync("account-1", TestHashes.LowercaseHex("set-edge"), expiresAfter, TestContext.Current.CancellationToken);
        IssuanceRecord? live = await Store()
            .FindRenewableAsync("account-1", TestHashes.LowercaseHex("set-live"), expiresAfter, TestContext.Current.CancellationToken);

        Assert.Null(edge);
        Assert.Equal("live", live?.Id);
        Assert.Equal(IssuanceRecord.RetentionAfterExpiry, IssuanceRecord.RenewableAfterExpiry);
    }

    [Fact]
    public void A_record_is_kept_for_thirty_days_past_the_certificates_expiry()
    {
        Assert.Equal(TimeSpan.FromDays(30), IssuanceRecord.RetentionAfterExpiry);
    }

    [Fact]
    public async Task The_unexpired_certificates_neither_revoked_nor_replaced_are_counted_by_template_and_key_and_their_Accounts_read()
    {
        // Issued a year before the evaluation at noon, so a certificate issued at noon a year ago
        // expires exactly then and is no longer counted.
        const string rsa = "1.2.840.113549.1.1.1";
        const string web = "1.3.6.1.4.1.311.21.8.1000.1";
        const string other = "1.3.6.1.4.1.311.21.8.1000.2";
        DateTime current = s_noon.AddYears(-1).AddSeconds(1);
        IssuanceRecordStore store = Store();
        IssuanceRecord revoked = Record("revoked", current, "account-c", web, rsa, 2048);
        IssuanceRecord replaced = Record("replaced", current, "account-c", web, rsa, 2048);
        revoked.Revoke(RevocationReason.Superseded, s_noon);
        replaced.MarkReplaced(s_noon);

        store.Add(Record("b-2048", current, "account-b", web, rsa, 2048));
        store.Add(Record("a-2048", current, "account-a", web, rsa, 2048));
        store.Add(Record("b-2048-again", current, "account-b", web, rsa, 2048));
        store.Add(Record("d-1024", current, "account-d", web, rsa, 1024));
        store.Add(Record("e-4096", current, "account-e", web, rsa, 4096));
        store.Add(Record("f-p256", current, "account-f", web));
        store.Add(Record("g-other", current, "account-g", other, rsa, 2048));
        store.Add(Record("expired", s_noon.AddYears(-1), "account-c", web, rsa, 2048));
        store.Add(revoked);
        store.Add(replaced);
        await store.SaveAsync(TestContext.Current.CancellationToken);

        IReadOnlyList<IssuedKeyCount> counts = await Store().UnexpiredKeyCountsAsync(s_noon, TestContext.Current.CancellationToken);
        IReadOnlyList<string> accounts = await Store().AccountsHoldingAsync(
            web,
            [KeyShape.Recorded(rsa, 2048), KeyShape.Recorded(rsa, 1024)],
            s_noon,
            TestContext.Current.CancellationToken);

        Assert.Equal(
            [
                new IssuedKeyCount(web, "1.2.840.10045.2.1 on curve 1.2.840.10045.3.1.7", 0, 1),
                new IssuedKeyCount(web, rsa, 1024, 1),
                new IssuedKeyCount(web, rsa, 2048, 3),
                new IssuedKeyCount(web, rsa, 4096, 1),
                new IssuedKeyCount(other, rsa, 2048, 1),
            ],
            counts.OrderBy(count => count.CertificateTemplateOid != web).ThenBy(count => count.KeyAlgorithmOid, StringComparer.Ordinal).ThenBy(count => count.RsaKeySize));
        Assert.Equal(["account-a", "account-b", "account-d"], accounts);
    }

    private async Task<IReadOnlyList<string>> RemainingAsync()
    {
        await using AcmeDbContext context = _database.NewContext();

        return await context.IssuanceRecords
            .OrderBy(record => record.NotAfterUtc)
            .Select(record => record.Id)
            .ToListAsync(TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task A_settlement_batch_takes_every_record_whose_Renewal_Window_opened_with_its_last_one()
    {
        // The batch settles the due records whose window opened no later than its last one's, all
        // of them, rather than whichever of those tied with it the plan reaches first (ADR 0021):
        // three certificates issued in one second go together in a batch of two, and the one
        // issued after them is left for the next batch. A record not yet due is left alone.
        IssuanceRecordStore store = Store();
        foreach (string id in new[] { "tied-1", "tied-2", "tied-3" })
        {
            store.Add(Revoked(Record(id, s_noon)));
        }

        store.Add(Revoked(Record("later", s_noon.AddMinutes(1))));
        store.Add(Record("not-due", s_noon.AddMinutes(2)));
        await store.SaveAsync(TestContext.Current.CancellationToken);
        DateTime now = s_noon.AddYears(1);

        int firstBatch = await Store().SettleRenewedAsync(now, limit: 2, TestContext.Current.CancellationToken);
        IReadOnlyList<string> settled = await SettledAsync();
        int secondBatch = await Store().SettleRenewedAsync(now, limit: 2, TestContext.Current.CancellationToken);

        Assert.Equal(3, firstBatch);
        Assert.Equal(["tied-1", "tied-2", "tied-3"], settled);
        Assert.Equal(1, secondBatch);
        Assert.Equal(["later", "tied-1", "tied-2", "tied-3"], await SettledAsync());
    }

    [Fact]
    public async Task Settling_takes_the_due_records_revoked_or_followed_by_a_later_unrevoked_certificate_from_the_moment_their_window_opens()
    {
        // Ids before the colon share an Identifier set (see SeedAsync). The evaluation runs the
        // moment the last of them comes due: "revoked" is due exactly then, and the rest earlier.
        // "renewed:old" has a later certificate for its set that was not revoked, "renewed:new" has
        // none after it, and "alone" was neither revoked nor followed.
        IssuanceRecordStore store = Store();
        store.Add(Record("renewed:old", s_noon));
        store.Add(Record("renewed:new", s_noon.AddDays(1)));
        store.Add(Record("alone", s_noon));
        IssuanceRecord revoked = Revoked(Record("revoked", s_noon.AddDays(2)));
        store.Add(revoked);
        await store.SaveAsync(TestContext.Current.CancellationToken);

        int settled = await Store().SettleRenewedAsync(revoked.RenewalWindowOpensAtUtc, limit: 10, TestContext.Current.CancellationToken);

        Assert.Equal(2, settled);
        Assert.Equal(["renewed:old", "revoked"], await SettledAsync());
    }

    [Fact]
    public async Task A_renewal_candidate_names_the_latest_unrevoked_certificate_issued_after_it_for_its_Identifier_set()
    {
        // Ids before the colon share an Identifier set (see SeedAsync). The evaluation runs the
        // moment the window of "alone", the last of them, opens; every record is a candidate then.
        IssuanceRecordStore store = Store();
        store.Add(Record("renewed:old", s_noon));
        store.Add(Record("renewed:middle", s_noon.AddDays(1)));
        store.Add(Record("renewed:new", s_noon.AddDays(2)));
        store.Add(Revoked(Record("renewed:revoked", s_noon.AddDays(3))));
        IssuanceRecord alone = Record("alone", s_noon.AddDays(4));
        store.Add(alone);
        await store.SaveAsync(TestContext.Current.CancellationToken);

        IReadOnlyList<RenewalCandidate> candidates = await Store().RenewalCandidatesAsync(alone.RenewalWindowOpensAtUtc, TestContext.Current.CancellationToken);

        (string Id, string? SameSetSuccessor)[] expected =
        [
            ("alone", null),
            ("renewed:middle", "1Arenewed:new"),
            ("renewed:new", null),
            ("renewed:old", "1Arenewed:new"),
            ("renewed:revoked", null),
        ];
        Assert.Equal(
            expected,
            candidates
                .Select(candidate => (candidate.Id, candidate.SameSetSuccessor))
                .OrderBy(candidate => candidate.Id, StringComparer.Ordinal));
    }

    [Fact]
    public async Task The_certificates_issued_after_a_moment_are_those_issued_later_and_not_revoked()
    {
        IssuanceRecordStore store = Store();
        store.Add(Record("earlier", s_noon.AddSeconds(-1)));
        store.Add(Record("at-that-moment", s_noon));
        store.Add(Record("later", s_noon.AddSeconds(1)));
        store.Add(Revoked(Record("revoked", s_noon.AddSeconds(2))));
        await store.SaveAsync(TestContext.Current.CancellationToken);
        List<string> issued = [];

        await foreach (IssuedIdentifiers later in Store().UnrevokedIssuedAfterAsync(s_noon).WithCancellation(TestContext.Current.CancellationToken))
        {
            issued.Add(later.SerialNumber);
        }

        Assert.Equal(["1Alater"], issued);
    }

    [Fact]
    public async Task Moving_the_renewal_notices_of_records_whose_windows_open_apart_moves_each_and_names_it_once()
    {
        // A batch names the range of the index on the renewal notice that its records' windows lie
        // in, from the earliest to the latest, whatever order the records are handed in.
        await SeedAsync(("first", s_noon, Cached: false), ("second", s_noon.AddDays(1), Cached: false), ("third", s_noon.AddDays(2), Cached: false));
        RenewalCandidate[] candidates = [Candidate(Record("third", s_noon.AddDays(2))), Candidate(Record("first", s_noon)), Candidate(Record("second", s_noon.AddDays(1)))];

        IReadOnlyList<string> moved = await Store().TryMoveRenewalNoticesAsync(
            candidates, RenewalNotice.None, RenewalNotice.Overdue, "evaluation-1", TestContext.Current.CancellationToken);

        Assert.Equal(["first", "second", "third"], moved.Order(StringComparer.Ordinal));

        await using AcmeDbContext context = _database.NewContext();
        Assert.Equal(
            ["first", "second", "third"],
            await context.IssuanceRecords
                .Where(record => record.RenewalNotice == RenewalNotice.Overdue && record.RenewalNoticeMovedBy == "evaluation-1")
                .OrderBy(record => record.Id)
                .Select(record => record.Id)
                .ToListAsync(TestContext.Current.CancellationToken));
    }

    private static RenewalCandidate Candidate(IssuanceRecord record) => new(
        record.Id,
        record.AccountId,
        record.Identifiers,
        record.CertificationAuthorityName,
        record.SerialNumber,
        record.IssuedAtUtc,
        record.NotAfterUtc,
        record.RenewalWindowOpensAtUtc,
        RevocationReason: null,
        RenewalNotice.None,
        SameSetSuccessor: null);

    private static IssuanceRecord Revoked(IssuanceRecord record)
    {
        record.Revoke(RevocationReason.Superseded, record.IssuedAtUtc);

        return record;
    }

    private async Task<IReadOnlyList<string>> SettledAsync()
    {
        await using AcmeDbContext context = _database.NewContext();

        return await context.IssuanceRecords
            .Where(record => record.RenewalNotice == RenewalNotice.Resolved)
            .OrderBy(record => record.Id)
            .Select(record => record.Id)
            .ToListAsync(TestContext.Current.CancellationToken);
    }

    private async Task<IReadOnlyList<string>> CachedAsync()
    {
        await using AcmeDbContext context = _database.NewContext();

        return await context.CachedChains
            .OrderBy(cachedChain => cachedChain.IssuanceRecordId)
            .Select(cachedChain => cachedChain.IssuanceRecordId)
            .ToListAsync(TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task Discarding_a_cached_chain_deletes_its_row_and_leaves_nothing_to_find()
    {
        // The row goes whole, so that the pages the sweep empties are given back; the record stays.
        await SeedAsync(("record", s_noon.AddDays(-8), Cached: true));

        await Store().DeleteCachedChainsDueBeforeAsync(s_noon, limit: 10, TestContext.Current.CancellationToken);

        Assert.Null(await Store().FindCachedChainAsync("record", TestContext.Current.CancellationToken));
        Assert.NotNull(await Store().FindByIdAsync("record", TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_record_reads_its_hashes_and_its_request_back_as_the_domain_wrote_them_and_is_found_by_them()
    {
        // The database holds each hash as its bytes; the domain, the logs, the Audit Events and the
        // ACME responses see the text they always did, in the same casing and encoding.
        string thumbprint = TestHashes.UppercaseHex("thumbprint");
        string csrHash = TestHashes.LowercaseHex("csr");
        string identifierSetHash = TestHashes.LowercaseHex("set");
        IssuanceRecordStore store = Store();
        store.Add(new IssuanceRecord
        {
            Id = "record",
            OrderId = "order",
            AccountId = "account-1",
            CertificationAuthorityName = "CONTOSO-ISSUING-CA",
            Identifiers = "dns:www.example.test",
            IdentifierSetHash = identifierSetHash,
            CertificateTemplateName = "AcmeWebServer",
            CertificateTemplateOid = "1.3.6.1.4.1.311.21.8.1000.1",
            TemplateRevision = 1,
            TemplateOverlapPeriod = TimeSpan.FromDays(42),
            RenewalWindowOpensAtUtc = s_noon.AddYears(1).AddDays(-42),
            KeyAlgorithmOid = "1.2.840.113549.1.1.1",
            RsaKeySize = 3072,
            RequestedExtendedKeyUsages = "1.3.6.1.5.5.7.3.1 1.3.6.1.5.5.7.3.2",
            ProfileNamed = true,
            ConfigurationString = "ca.example.test\\CONTOSO-ISSUING-CA",
            RequestId = 4711,
            SerialNumber = "1A00000000000000000000000000000000000001",
            IssuerKeyIdentifier = "0A1B2C3D4E5F60718293A4B5C6D7E8F901234567",
            CertificateThumbprint = thumbprint,
            CsrHash = csrHash,
            IssuedAtUtc = s_noon,
            NotAfterUtc = s_noon.AddYears(1),
        });
        await store.SaveAsync(TestContext.Current.CancellationToken);

        IssuanceRecord byThumbprint = (await Store().FindByCertificateThumbprintAsync(thumbprint, TestContext.Current.CancellationToken))!;
        IssuanceRecord? byCoordinates = await Store().FindByIssuerKeyIdentifierAndSerialNumberAsync(
            "0A1B2C3D4E5F60718293A4B5C6D7E8F901234567",
            "1A00000000000000000000000000000000000001",
            TestContext.Current.CancellationToken);

        Assert.Equal("record", byThumbprint.Id);
        Assert.Equal(thumbprint, byThumbprint.CertificateThumbprint);
        Assert.Equal(csrHash, byThumbprint.CsrHash);
        Assert.Equal(identifierSetHash, byThumbprint.IdentifierSetHash);
        Assert.Equal("0A1B2C3D4E5F60718293A4B5C6D7E8F901234567", byThumbprint.IssuerKeyIdentifier);
        Assert.Equal("record", byCoordinates?.Id);
        Assert.Equal(KeyShape.Recorded("1.2.840.113549.1.1.1", 3072), byThumbprint.RequestedKey());
        Assert.Equal(["1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2"], byThumbprint.RequestedExtendedKeyUsageSet().Order(StringComparer.Ordinal));
        Assert.True(byThumbprint.ProfileNamed);
        Assert.Equal([s_noon], await Store().IssuedSinceAsync(identifierSetHash, s_noon, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_certificate_identifier_or_serial_number_in_another_letter_case_finds_no_record()
    {
        // Both providers compare identifiers and serial numbers ordinally: the URL the client was
        // handed is the one spelling that finds its certificate, as RFC 3986 compares a path.
        await SeedAsync(("abc", s_noon, Cached: false));
        await using (AcmeDbContext context = _database.NewContext())
        {
            IssuanceRecord seeded = await context.IssuanceRecords.SingleAsync(TestContext.Current.CancellationToken);
            context.Entry(seeded).Property(record => record.IssuerKeyIdentifier).CurrentValue = "0A1B";
            await context.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        Assert.NotNull(await Store().FindByIdAsync("abc", TestContext.Current.CancellationToken));
        Assert.Null(await Store().FindByIdAsync("ABC", TestContext.Current.CancellationToken));
        Assert.NotNull(await Store().FindByIssuerKeyIdentifierAndSerialNumberAsync("0A1B", "1Aabc", TestContext.Current.CancellationToken));
        Assert.Null(await Store().FindByIssuerKeyIdentifierAndSerialNumberAsync("0A1B", "1AABC", TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Of_two_requests_that_mark_one_record_revoked_the_first_marks_it_and_the_second_finds_it_marked()
    {
        // Both read the record unrevoked before either marks it, as two revocations of one
        // certificate do. The mark is conditional on the row, not on what either context read.
        await SeedAsync(("record", s_noon, Cached: false));
        await using AcmeDbContext firstContext = _database.NewContext();
        await using AcmeDbContext secondContext = _database.NewContext();
        IssuanceRecordStore first = new(firstContext, _database.Options());
        IssuanceRecordStore second = new(secondContext, _database.Options());
        IssuanceRecord firstRead = (await first.FindByIdAsync("record", TestContext.Current.CancellationToken))!;
        IssuanceRecord secondRead = (await second.FindByIdAsync("record", TestContext.Current.CancellationToken))!;

        bool firstMarked = await first.TryMarkRevokedAsync(firstRead, RevocationReason.KeyCompromise, s_noon, TestContext.Current.CancellationToken);
        bool secondMarked = await second.TryMarkRevokedAsync(secondRead, RevocationReason.Superseded, s_noon.AddMinutes(1), TestContext.Current.CancellationToken);

        Assert.True(firstMarked);
        Assert.False(secondMarked);
        Assert.True(firstRead.IsRevoked);
        Assert.False(secondRead.IsRevoked);
        IssuanceRecord stored = (await Store().FindByIdAsync("record", TestContext.Current.CancellationToken))!;
        Assert.Equal(s_noon, stored.RevokedAtUtc);
        Assert.Equal(RevocationReason.KeyCompromise, stored.RevocationReason);
    }

    [Fact]
    public async Task A_mark_is_written_once_and_a_later_save_of_the_record_for_another_reason_does_not_write_it_again()
    {
        // Another writer of the record (the cache sweep, renewal information) saves through the
        // same context; the mark it carries is what the database holds, so it is not a change.
        await SeedAsync(("record", s_noon, Cached: true));
        await using AcmeDbContext context = _database.NewContext();
        IssuanceRecordStore store = new(context, _database.Options());
        IssuanceRecord record = (await store.FindByIdAsync("record", TestContext.Current.CancellationToken))!;

        await store.TryMarkRevokedAsync(record, RevocationReason.CessationOfOperation, s_noon, TestContext.Current.CancellationToken);

        Assert.Equal(EntityState.Unchanged, context.Entry(record).State);
        Assert.Equal(RevocationReason.CessationOfOperation, record.RevocationReason);
        Assert.Equal(s_noon, record.RevokedAtUtc);
    }

    [Fact]
    public async Task Marking_no_record_is_the_caller_s_error()
    {
        await Assert.ThrowsAsync<ArgumentNullException>(() =>
            Store().TryMarkRevokedAsync(null!, RevocationReason.Unspecified, s_noon, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task The_record_handed_in_carries_the_mark_even_when_another_context_read_it()
    {
        // The store's context does not track this record, so nothing but the store itself puts
        // the mark on it.
        await SeedAsync(("record", s_noon, Cached: false));
        IssuanceRecord record = (await Store().FindByIdAsync("record", TestContext.Current.CancellationToken))!;
        await using AcmeDbContext context = _database.NewContext();

        bool marked = await new IssuanceRecordStore(context, _database.Options())
            .TryMarkRevokedAsync(record, RevocationReason.KeyCompromise, s_noon, TestContext.Current.CancellationToken);

        Assert.True(marked);
        Assert.Equal(s_noon, record.RevokedAtUtc);
        Assert.Equal(RevocationReason.KeyCompromise, record.RevocationReason);
    }
}
