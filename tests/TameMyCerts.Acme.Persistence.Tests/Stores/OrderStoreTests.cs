using System.Globalization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Persistence.Tests.Stores;

/// <summary>
/// The sweep's view of Orders (ADR 0021): the ones that expired a reuse window ago, oldest first
/// and in batches, so that no cycle holds a long transaction.
/// </summary>
public sealed class OrderStoreTests : IDisposable
{
    private readonly TestDatabase _database = new();

    public void Dispose() => _database.Dispose();

    private OrderStore Store() => new(_database.NewContext(), _database.Options());

    [Fact]
    public async Task Accepting_pending_changes_takes_them_as_saved_so_that_a_further_save_writes_nothing()
    {
        // What a save that threw although the database committed it leaves behind: rows the
        // context still holds as to insert and to update. Accepted, they stay as they are in
        // memory, and nothing is written for them again.
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;

        await using (AcmeDbContext arrange = _database.NewContext())
        {
            arrange.Accounts.Add(new Account { Id = "account-1", Thumbprint = TestHashes.Base64Url("thumbprint-1"), PublicKey = "{}", CreatedAtUtc = now, LastSeenAtUtc = now });
            await arrange.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        await using AcmeDbContext context = _database.NewContext();
        Account loaded = await context.Accounts.SingleAsync(TestContext.Current.CancellationToken);
        loaded.LastSeenAtUtc = now.AddHours(1);
        context.Accounts.Add(new Account { Id = "account-2", Thumbprint = TestHashes.Base64Url("thumbprint-2"), PublicKey = "{}", CreatedAtUtc = now, LastSeenAtUtc = now });

        new OrderStore(context, _database.Options()).AcceptPendingChanges();

        Assert.All(context.ChangeTracker.Entries(), entry => Assert.Equal(EntityState.Unchanged, entry.State));
        Assert.Equal(now.AddHours(1), loaded.LastSeenAtUtc);
        Assert.Equal(0, await context.SaveChangesAsync(TestContext.Current.CancellationToken));
        await using AcmeDbContext reader = _database.NewContext();
        Account stored = await reader.Accounts.SingleAsync(TestContext.Current.CancellationToken);
        Assert.Equal("account-1", stored.Id);
        Assert.Equal(now, stored.LastSeenAtUtc);
    }

    [Fact]
    public async Task The_sweep_deletes_Orders_expired_for_a_reuse_window_oldest_first_in_batches_and_leaves_their_Authorizations()
    {
        // A valid Authorization is shared by every Order the Account places for the Identifier
        // within the reuse window, so an Order leaving takes its links with it, never the
        // Authorization: whether that has anything left to do is the Authorization sweep's question.
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;
        DateTime cutoff = now - Order.RetentionAfterExpiry;

        await using (AcmeDbContext arrange = _database.NewContext())
        {
            arrange.Accounts.Add(new Account { Id = "account-1", Thumbprint = TestHashes.Base64Url("thumbprint-1"), PublicKey = "{}", CreatedAtUtc = now, LastSeenAtUtc = now });
            Authorization shared = new()
            {
                CreatedAtUtc = now,
                Id = "shared",
                AccountId = "account-1",
                IdentifierType = IdentifierType.Dns,
                IdentifierValue = "www.example.test",
                Status = AuthorizationStatus.Valid,
                ExpiresAtUtc = now.AddDays(-20),
            };
            arrange.Orders.AddRange(
                Expired("oldest", cutoff.AddDays(-2), shared),
                Expired("middle", cutoff.AddDays(-1), shared),
                Expired("due", cutoff, shared),
                Expired("live", cutoff.AddSeconds(1), shared));
            await arrange.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        int firstBatch = await Store().DeleteExpiredBeforeAsync(cutoff, limit: 2, TestContext.Current.CancellationToken);
        IReadOnlyList<string> afterFirst = await RemainingAsync();
        int secondBatch = await Store().DeleteExpiredBeforeAsync(cutoff, limit: 2, TestContext.Current.CancellationToken);
        int nothingLeft = await Store().DeleteExpiredBeforeAsync(cutoff, limit: 2, TestContext.Current.CancellationToken);
        Order live = (await Store().FindByIdAsync("live", TestContext.Current.CancellationToken))!;

        Assert.Equal(2, firstBatch);
        Assert.Equal(["due", "live"], afterFirst);
        Assert.Equal(1, secondBatch);
        Assert.Equal(0, nothingLeft);
        Assert.Equal(["live"], await RemainingAsync());
        Assert.Equal("shared", Assert.Single(live.Authorizations).Id);
    }

    [Fact]
    public async Task The_sweep_deletes_Orders_a_day_after_they_went_invalid_whichever_way_they_did_and_no_others()
    {
        // None of these has reached its own expiry, so it is the invalid state that deletes them.
        // The pending ones are placed a minute apart, since a batch takes every Order placed with
        // its last one (ADR 0021).
        // Finalization stores when it failed an Order; an Order that went invalid through an
        // Authorization is read from that Authorization's expiry, which is never earlier than the
        // moment it failed or ran out.
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;
        DateTime cutoff = now - Order.RetentionAfterInvalid;

        await using (AcmeDbContext arrange = _database.NewContext())
        {
            arrange.Accounts.Add(new Account { Id = "account-1", Thumbprint = TestHashes.Base64Url("thumbprint-1"), PublicKey = "{}", CreatedAtUtc = now, LastSeenAtUtc = now });
            Authorization fresh = ForAuthorization("fresh", AuthorizationStatus.Valid, now.AddDays(3));
            arrange.Orders.AddRange(
                Held("failed-due", OrderStatus.Invalid, now, failedAt: cutoff, ForAuthorization("a1", AuthorizationStatus.Valid, now.AddDays(3))),
                Held("failed-older", OrderStatus.Invalid, now, failedAt: cutoff.AddHours(-5), ForAuthorization("a0", AuthorizationStatus.Valid, now.AddDays(3))),
                Held("failed-recent", OrderStatus.Invalid, now, failedAt: cutoff.AddSeconds(1), ForAuthorization("a2", AuthorizationStatus.Valid, now.AddDays(3))),
                Held("ran-out-due", OrderStatus.Pending, now.AddMinutes(-3), failedAt: null, ForAuthorization("a3", AuthorizationStatus.Pending, cutoff)),
                Held("ran-out-recent", OrderStatus.Pending, now, failedAt: null, ForAuthorization("a4", AuthorizationStatus.Pending, cutoff.AddSeconds(1))),
                Held("failed-challenge-due", OrderStatus.Pending, now.AddMinutes(-2), failedAt: null, ForAuthorization("a5", AuthorizationStatus.Invalid, cutoff.AddHours(-3))),
                Held("one-of-two-due", OrderStatus.Pending, now.AddMinutes(-1), failedAt: null, fresh, ForAuthorization("a6", AuthorizationStatus.Valid, cutoff.AddHours(-1))),
                Held("valid-keeps-its-certificate", OrderStatus.Valid, now, failedAt: null, ForAuthorization("a7", AuthorizationStatus.Valid, cutoff.AddDays(-1))),
                Held("processing", OrderStatus.Processing, now, failedAt: null, ForAuthorization("a8", AuthorizationStatus.Valid, cutoff.AddDays(-1))),
                Held("ready", OrderStatus.Pending, now, failedAt: null, ForAuthorization("a9", AuthorizationStatus.Valid, now.AddDays(3))));
            await arrange.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        int firstBatch = await Store().DeleteInvalidBeforeAsync(cutoff, limit: 2, TestContext.Current.CancellationToken);
        int secondBatch = await Store().DeleteInvalidBeforeAsync(cutoff, limit: 2, TestContext.Current.CancellationToken);
        int thirdBatch = await Store().DeleteInvalidBeforeAsync(cutoff, limit: 2, TestContext.Current.CancellationToken);
        int nothingLeft = await Store().DeleteInvalidBeforeAsync(cutoff, limit: 2, TestContext.Current.CancellationToken);

        Assert.Equal(2, firstBatch);
        Assert.Equal(2, secondBatch);
        Assert.Equal(1, thirdBatch);
        Assert.Equal(0, nothingLeft);
        Assert.Equal(
            ["failed-recent", "processing", "ran-out-recent", "ready", "valid-keeps-its-certificate"],
            (await RemainingAsync()).Order().ToList());
    }

    [Fact]
    public async Task A_batch_of_the_invalid_sweep_counts_the_failed_Orders_it_deleted_against_its_limit()
    {
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;
        DateTime cutoff = now - Order.RetentionAfterInvalid;

        await using (AcmeDbContext arrange = _database.NewContext())
        {
            arrange.Accounts.Add(new Account { Id = "account-1", Thumbprint = TestHashes.Base64Url("thumbprint-1"), PublicKey = "{}", CreatedAtUtc = now, LastSeenAtUtc = now });
            arrange.Orders.AddRange(
                Held("failed", OrderStatus.Invalid, now, failedAt: cutoff, ForAuthorization("a0", AuthorizationStatus.Valid, now.AddDays(3))),
                Held("ran-out-1", OrderStatus.Pending, now.AddMinutes(-3), failedAt: null, ForAuthorization("a1", AuthorizationStatus.Pending, cutoff)),
                Held("ran-out-2", OrderStatus.Pending, now.AddMinutes(-2), failedAt: null, ForAuthorization("a2", AuthorizationStatus.Pending, cutoff)),
                Held("ran-out-3", OrderStatus.Pending, now.AddMinutes(-1), failedAt: null, ForAuthorization("a3", AuthorizationStatus.Pending, cutoff)));
            await arrange.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        int batch = await Store().DeleteInvalidBeforeAsync(cutoff, limit: 2, TestContext.Current.CancellationToken);

        // One failed Order and one pending one: the limit holds for the batch, not for each kind.
        Assert.Equal(2, batch);
        IReadOnlyList<string> remaining = await RemainingAsync();
        Assert.Equal(2, remaining.Count);
        Assert.DoesNotContain("failed", remaining);
    }

    [Fact]
    public async Task A_batch_of_the_invalid_sweep_that_the_failed_Orders_fill_sends_nothing_for_the_pending_ones()
    {
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;
        DateTime cutoff = now - Order.RetentionAfterInvalid;

        await using (AcmeDbContext arrange = _database.NewContext())
        {
            arrange.Accounts.Add(new Account { Id = "account-1", Thumbprint = TestHashes.Base64Url("thumbprint-1"), PublicKey = "{}", CreatedAtUtc = now, LastSeenAtUtc = now });
            arrange.Orders.AddRange(
                Held("failed-1", OrderStatus.Invalid, now, failedAt: cutoff, ForAuthorization("a0", AuthorizationStatus.Valid, now.AddDays(3))),
                Held("failed-2", OrderStatus.Invalid, now, failedAt: cutoff, ForAuthorization("a1", AuthorizationStatus.Valid, now.AddDays(3))),
                Held("ran-out", OrderStatus.Pending, now, failedAt: null, ForAuthorization("a2", AuthorizationStatus.Pending, cutoff)));
            await arrange.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        StatementCount statements = new();
        await using AcmeDbContext context = _database.NewContext(statements);

        int batch = await new OrderStore(context, _database.Options()).DeleteInvalidBeforeAsync(cutoff, limit: 2, TestContext.Current.CancellationToken);

        Assert.Equal(2, batch);
        // The batch of failed Orders is a read of its last row and a delete (RetentionBatch).
        Assert.Equal(2, statements.Sent);
        Assert.Equal(["ran-out"], await RemainingAsync());
    }

    [Fact]
    public async Task A_batch_of_the_invalid_sweep_deletes_the_Orders_that_failed_longest_ago_first()
    {
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;
        DateTime cutoff = now - Order.RetentionAfterInvalid;

        await using (AcmeDbContext arrange = _database.NewContext())
        {
            arrange.Accounts.Add(new Account { Id = "account-1", Thumbprint = TestHashes.Base64Url("thumbprint-1"), PublicKey = "{}", CreatedAtUtc = now, LastSeenAtUtc = now });
            arrange.Orders.AddRange(
                Held("failed-last", OrderStatus.Invalid, now, failedAt: cutoff, ForAuthorization("a0", AuthorizationStatus.Valid, now.AddDays(3))),
                Held("failed-first", OrderStatus.Invalid, now, failedAt: cutoff.AddHours(-2), ForAuthorization("a1", AuthorizationStatus.Valid, now.AddDays(3))),
                Held("failed-between", OrderStatus.Invalid, now, failedAt: cutoff.AddHours(-1), ForAuthorization("a2", AuthorizationStatus.Valid, now.AddDays(3))));
            await arrange.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        int batch = await Store().DeleteInvalidBeforeAsync(cutoff, limit: 2, TestContext.Current.CancellationToken);

        Assert.Equal(2, batch);
        Assert.Equal(["failed-last"], await RemainingAsync());
    }

    [Fact]
    public async Task A_batch_of_the_invalid_sweep_deletes_the_oldest_pending_Orders_first()
    {
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;
        DateTime cutoff = now - Order.RetentionAfterInvalid;

        await using (AcmeDbContext arrange = _database.NewContext())
        {
            arrange.Accounts.Add(new Account { Id = "account-1", Thumbprint = TestHashes.Base64Url("thumbprint-1"), PublicKey = "{}", CreatedAtUtc = now, LastSeenAtUtc = now });
            arrange.Orders.AddRange(
                Held("placed-last", OrderStatus.Pending, now, failedAt: null, ForAuthorization("a0", AuthorizationStatus.Pending, cutoff)),
                Held("placed-first", OrderStatus.Pending, now.AddHours(-2), failedAt: null, ForAuthorization("a1", AuthorizationStatus.Pending, cutoff)),
                Held("placed-between", OrderStatus.Pending, now.AddHours(-1), failedAt: null, ForAuthorization("a2", AuthorizationStatus.Pending, cutoff)));
            await arrange.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        int batch = await Store().DeleteInvalidBeforeAsync(cutoff, limit: 2, TestContext.Current.CancellationToken);

        Assert.Equal(2, batch);
        Assert.Equal(["placed-last"], await RemainingAsync());
    }

    [Fact]
    public async Task Saving_the_intent_without_an_Order_is_refused_by_name()
    {
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;
        Account account = new() { Id = "account-1", Thumbprint = TestHashes.Base64Url("thumbprint-1"), PublicKey = "{}", CreatedAtUtc = now, LastSeenAtUtc = now };

        ArgumentNullException refusal = await Assert.ThrowsAsync<ArgumentNullException>(
            () => Store().TrySaveIntentAsync(null!, account, TestContext.Current.CancellationToken));

        Assert.Equal("order", refusal.ParamName);
    }

    [Fact]
    public async Task Recording_an_issuance_without_an_Order_is_refused_by_name_before_the_issuance_is_read()
    {
        ArgumentNullException refusal = await Assert.ThrowsAsync<ArgumentNullException>(
            () => Store().TryRecordIssuanceAsync(null!, null!, predecessor: null, TimeProvider.System, NullLogger.Instance, TestContext.Current.CancellationToken));

        Assert.Equal("order", refusal.ParamName);
    }

    [Fact]
    public async Task The_Orders_whose_submission_was_lost_are_read_oldest_submission_first_up_to_the_limit()
    {
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;
        DateTime cutoff = now - Order.SubmissionTimeout;

        await using (AcmeDbContext arrange = _database.NewContext())
        {
            arrange.Accounts.Add(new Account { Id = "account-1", Thumbprint = TestHashes.Base64Url("thumbprint-1"), PublicKey = "{}", CreatedAtUtc = now, LastSeenAtUtc = now });
            arrange.Orders.AddRange(
                Submitted("middle", cutoff.AddMinutes(-2), ForAuthorization("a0", AuthorizationStatus.Valid, now.AddDays(3))),
                Submitted("newest-lost", cutoff, ForAuthorization("a1", AuthorizationStatus.Valid, now.AddDays(3))),
                Submitted("oldest", cutoff.AddMinutes(-3), ForAuthorization("a2", AuthorizationStatus.Valid, now.AddDays(3))),
                Submitted("still-submitting", cutoff.AddSeconds(1), ForAuthorization("a3", AuthorizationStatus.Valid, now.AddDays(3))));
            await arrange.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        IReadOnlyList<Order> lost = await Store().SubmittedBeforeAsync(cutoff, limit: 2, TestContext.Current.CancellationToken);

        Assert.Equal(["oldest", "middle"], lost.Select(order => order.Id));
    }

    [Fact]
    public async Task Granting_the_Renewal_Exemption_without_a_Predecessor_Certificate_is_refused_by_name()
    {
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;
        Order order = Claiming("first", OrderStatus.Pending, now.AddDays(7), ForAuthorization("a1", AuthorizationStatus.Pending, now.AddHours(2)));

        ArgumentNullException refusal = await Assert.ThrowsAsync<ArgumentNullException>(
            () => Store().TryAddWithRenewalExemptionAsync(order, null!, now, TestContext.Current.CancellationToken));

        Assert.Equal("predecessor", refusal.ParamName);
    }

    [Fact]
    public void An_invalid_Order_is_kept_for_a_day_after_it_went_invalid()
    {
        Assert.Equal(TimeSpan.FromDays(1), Order.RetentionAfterInvalid);
    }

    [Fact]
    public void An_Order_is_kept_for_a_reuse_window_past_its_expiry()
    {
        // Its expiry is the latest it can reach a terminal state; the reuse window after that is
        // when nothing can reference it any more.
        Assert.Equal(Authorization.ValidLifetime, Order.RetentionAfterExpiry);
    }

    [Fact]
    public async Task An_Order_is_reusable_only_when_everything_that_makes_the_request_matches_and_it_is_unfinished()
    {
        // Pending covers ready too: whether an Order is waiting on an Authorization is derived. An
        // Authorization that failed or expired makes the Order invalid, whatever it still stores.
        // The Orders that are not reusable (processing, valid, invalid, expired, failed
        // Authorization) are placed at now, after newest-ready, on purpose: the newest candidate
        // wins, so any of them becoming reusable would be found instead of newest-ready.
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;

        await using (AcmeDbContext arrange = _database.NewContext())
        {
            foreach (string id in new[] { "account-1", "account-2" })
            {
                arrange.Accounts.Add(new Account { Id = id, Thumbprint = TestHashes.Base64Url("thumbprint-" + id), PublicKey = "{}", CreatedAtUtc = now, LastSeenAtUtc = now });
            }

            Authorization Auth(string id, AuthorizationStatus status, DateTime expiresAt) => new()
            {
                CreatedAtUtc = now,
                Id = id,
                AccountId = "account-1",
                IdentifierType = IdentifierType.Dns,
                IdentifierValue = "www.example.test",
                Status = status,
                ExpiresAtUtc = expiresAt,
            };

            Authorization pending = Auth("pending", AuthorizationStatus.Pending, now.AddDays(7));
            Authorization valid = Auth("valid", AuthorizationStatus.Valid, now.AddDays(30));
            Authorization failed = Auth("failed", AuthorizationStatus.Invalid, now.AddDays(7));

            arrange.Orders.AddRange(
                Reusable("older-pending", pending, created: now.AddMinutes(-10)),
                Reusable("newest-ready", valid, created: now.AddMinutes(-1)),
                Reusable("other-account", pending, accountId: "account-2"),
                Reusable("other-set", pending, hash: "other"),
                Reusable("other-template", pending, oid: "1.2.3"),
                Reusable("no-template", pending, oid: null),
                Reusable("replacing", pending, replaces: "a.b"),
                Reusable("processing", valid, status: OrderStatus.Processing),
                Reusable("valid-order", valid, status: OrderStatus.Valid),
                Reusable("invalid-order", pending, status: OrderStatus.Invalid),
                Reusable("expired", pending, expiresAt: now),
                Reusable("failed-authorization", failed));
            await arrange.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        Task<Order?> Find(string account = "account-1", string hash = "hash", string? oid = "1.3.6.1.4.1.311.21.8.1000.1", string? replaces = null) =>
            Store().FindReusableAsync(account, TestHashes.LowercaseHex(hash), oid, replaces, now, TestContext.Current.CancellationToken);

        Assert.Equal("newest-ready", (await Find())!.Id);
        Assert.Equal("other-account", (await Find("account-2"))!.Id);
        Assert.Equal("other-set", (await Find(hash: "other"))!.Id);
        Assert.Equal("other-template", (await Find(oid: "1.2.3"))!.Id);
        Assert.Equal("no-template", (await Find(oid: null))!.Id);
        Assert.Equal("replacing", (await Find(replaces: "a.b"))!.Id);
        Assert.Null(await Find(replaces: "c.d"));
        Assert.Null(await Find(hash: "unknown"));
        Assert.Null(await Find("account-3"));
    }

    [Fact]
    public async Task Of_two_reusable_Orders_placed_at_the_same_moment_the_one_first_by_identifier_is_reused()
    {
        // Every newOrder for the request is answered with the same Order, not whichever the
        // database happens to return first.
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;
        Authorization pending = ForAuthorization("pending", AuthorizationStatus.Pending, now.AddDays(1));

        await using (AcmeDbContext arrange = _database.NewContext())
        {
            arrange.Accounts.Add(new Account { Id = "account-1", Thumbprint = TestHashes.Base64Url("thumbprint-1"), PublicKey = "{}", CreatedAtUtc = now, LastSeenAtUtc = now });
            arrange.Orders.AddRange(
                Reusable("b-tie", pending, created: now.AddMinutes(-1)),
                Reusable("a-tie", pending, created: now.AddMinutes(-1)));
            await arrange.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        Order? found = await Store().FindReusableAsync(
            "account-1",
            TestHashes.LowercaseHex("hash"),
            "1.3.6.1.4.1.311.21.8.1000.1",
            null,
            now,
            TestContext.Current.CancellationToken);

        Assert.Equal("a-tie", found?.Id);
    }

    [Fact]
    public async Task A_page_of_the_Accounts_Orders_holds_what_can_still_be_listed_oldest_first_and_says_where_the_next_begins()
    {
        // Stored invalid and a pending Order past its expiry are certainly not listed, so the
        // database leaves them out. A valid or processing Order past its expiry is still listed
        // (its certificate can be fetched until retention sweeps it), so it stays. Two Orders
        // placed at the same moment are told apart by identifier.
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;
        DateTime t0 = now.AddHours(-10);
        Authorization authorization = new()
        {
            CreatedAtUtc = now,
            Id = "authz",
            AccountId = "account-1",
            IdentifierType = IdentifierType.Dns,
            IdentifierValue = "www.example.test",
            Status = AuthorizationStatus.Valid,
            ExpiresAtUtc = now.AddDays(30),
        };

        await using (AcmeDbContext arrange = _database.NewContext())
        {
            arrange.Accounts.Add(new Account { Id = "account-1", Thumbprint = TestHashes.Base64Url("thumbprint-1"), PublicKey = "{}", CreatedAtUtc = now, LastSeenAtUtc = now });
            arrange.Orders.AddRange(
                Reusable("a-first", authorization, created: t0, expiresAt: now.AddDays(1)),
                Reusable("b-tie", authorization, created: t0.AddHours(1), expiresAt: now.AddDays(1)),
                Reusable("a-tie", authorization, created: t0.AddHours(1), expiresAt: now.AddDays(1)),
                Reusable("stored-invalid", authorization, status: OrderStatus.Invalid, created: t0.AddHours(2), expiresAt: now.AddDays(1)),
                Reusable("pending-expired", authorization, created: t0.AddHours(3), expiresAt: now),
                Reusable("valid-expired", authorization, status: OrderStatus.Valid, created: t0.AddHours(4), expiresAt: now.AddHours(-1)),
                Reusable("processing", authorization, status: OrderStatus.Processing, created: t0.AddHours(5), expiresAt: now.AddDays(1)),
                Reusable("other-account", authorization, accountId: "account-2", created: t0.AddHours(6), expiresAt: now.AddDays(1)));
            await arrange.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        List<string> seen = [];
        List<int> sizes = [];
        OrdersPosition? after = null;

        do
        {
            OrdersPage page = await Store().PageForAccountAsync("account-1", now, after, 2, TestContext.Current.CancellationToken);
            seen.AddRange(page.Orders.Select(order => order.Id));
            sizes.Add(page.Orders.Count);
            Assert.All(page.Orders, order => Assert.Single(order.Authorizations));
            after = page.Next;
        }
        while (after is not null);

        Assert.Equal(["a-first", "a-tie", "b-tie", "valid-expired", "processing"], seen);
        Assert.Equal([2, 2, 1], sizes);
    }

    [Fact]
    public async Task A_page_exactly_full_with_nothing_after_it_has_no_next_page()
    {
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;
        Authorization authorization = new()
        {
            CreatedAtUtc = now,
            Id = "authz",
            AccountId = "account-1",
            IdentifierType = IdentifierType.Dns,
            IdentifierValue = "www.example.test",
            Status = AuthorizationStatus.Valid,
            ExpiresAtUtc = now.AddDays(30),
        };

        await using (AcmeDbContext arrange = _database.NewContext())
        {
            arrange.Accounts.Add(new Account { Id = "account-1", Thumbprint = TestHashes.Base64Url("thumbprint-1"), PublicKey = "{}", CreatedAtUtc = now, LastSeenAtUtc = now });
            arrange.Orders.AddRange(
                Reusable("one", authorization, created: now.AddHours(-2), expiresAt: now.AddDays(1)),
                Reusable("two", authorization, created: now.AddHours(-1), expiresAt: now.AddDays(1)));
            await arrange.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        OrdersPage page = await Store().PageForAccountAsync("account-1", now, null, 2, TestContext.Current.CancellationToken);

        Assert.Equal(["one", "two"], page.Orders.Select(order => order.Id));
        Assert.Null(page.Next);
    }

    [Fact]
    public async Task A_Replacement_Claim_stands_exactly_while_Order_StatusAt_says_its_Order_is_not_invalid_and_no_Order_is_loaded()
    {
        // RFC 9773 §5 releases a claim when its Order becomes invalid, which for a pending Order
        // is a fact about its expiry and its Authorizations at this moment. The database answers
        // it alone, with Order.StatusAt and Authorization.StatusAt written out in SQL, so the
        // expected answer for every fixture is asked of StatusAt itself: a change to either that
        // the query does not follow fails here. The fixtures cover every stored Order status, the
        // Order's expiry and each Authorization's just before, at and just after now, no
        // Authorization at all, every Authorization status, and an Order with two.
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;
        List<Order> fixtures = ReplacementClaimFixtures(now);
        var expected = fixtures.ToDictionary(
            order => order.Replaces!,
            order => order.StatusAt(now) is not OrderStatus.Invalid);
        expected["claim-never-claimed"] = false;

        await using (AcmeDbContext arrange = _database.NewContext())
        {
            arrange.Accounts.Add(new Account { Id = "account-1", Thumbprint = TestHashes.Base64Url("thumbprint-1"), PublicKey = "{}", CreatedAtUtc = now, LastSeenAtUtc = now });
            arrange.Orders.AddRange(fixtures);
            await arrange.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        await using AcmeDbContext context = _database.NewContext();
        OrderStore store = new(context, _database.Options());
        Dictionary<string, bool> claimed = [];

        foreach (string replaces in expected.Keys)
        {
            claimed[replaces] = await store.IsClaimedAsync(replaces, now, TestContext.Current.CancellationToken);
        }

        Assert.Equal(
            expected.Where(answer => answer.Value).Select(answer => answer.Key).Order(StringComparer.Ordinal),
            claimed.Where(answer => answer.Value).Select(answer => answer.Key).Order(StringComparer.Ordinal));
        Assert.Contains(fixtures, order => expected[order.Replaces!]);
        Assert.Contains(fixtures, order => !expected[order.Replaces!]);
        Assert.Empty(context.ChangeTracker.Entries());
    }

    /// <summary>
    /// One Order claiming a Predecessor Certificate of its own for each combination of stored
    /// status, Order expiry and Authorizations held: none, one of every status at every expiry,
    /// and a valid one beside one of every status.
    /// </summary>
    private static List<Order> ReplacementClaimFixtures(DateTime now)
    {
        DateTime[] orderExpiries = [now.AddSeconds(-1), now, now.AddSeconds(1), now.AddDays(7)];
        DateTime[] authorizationExpiries = [now.AddSeconds(-1), now, now.AddSeconds(1), now.AddDays(3)];
        List<Func<string, Authorization[]>> holdings = [_ => []];

        foreach (AuthorizationStatus status in Enum.GetValues<AuthorizationStatus>())
        {
            foreach (DateTime expiry in authorizationExpiries)
            {
                holdings.Add(prefix => [ForAuthorization(prefix + "a", status, expiry)]);
            }

            holdings.Add(prefix =>
            [
                ForAuthorization(prefix + "a", AuthorizationStatus.Valid, now.AddDays(3)),
                ForAuthorization(prefix + "b", status, now.AddHours(1)),
            ]);
        }

        List<Order> fixtures = [];

        foreach (OrderStatus status in Enum.GetValues<OrderStatus>())
        {
            foreach (DateTime expiry in orderExpiries)
            {
                foreach (Func<string, Authorization[]> holding in holdings)
                {
                    string id = "o" + fixtures.Count.ToString(CultureInfo.InvariantCulture);
                    fixtures.Add(Claiming(id, status, expiry, holding(id)));
                }
            }
        }

        return fixtures;
    }

    [Fact]
    public async Task The_Renewal_Exemption_is_granted_with_the_Order_once_and_an_Order_racing_for_it_writes_nothing()
    {
        // Two Orders for one Predecessor Certificate, each through a context of its own that read
        // the Issuance Record before either was saved: both saw no exemption granted. The mark is
        // conditional on the row, so the second finds it written and saves nothing, its Order
        // included, and its caller places that Order as any other.
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;

        await using (AcmeDbContext arrange = _database.NewContext())
        {
            arrange.Accounts.Add(new Account { Id = "account-1", Thumbprint = TestHashes.Base64Url("thumbprint-1"), PublicKey = "{}", CreatedAtUtc = now, LastSeenAtUtc = now });
            arrange.IssuanceRecords.Add(Predecessor(now));
            await arrange.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        await using AcmeDbContext first = _database.NewContext();
        await using AcmeDbContext second = _database.NewContext();
        IssuanceRecord firstRead = await first.IssuanceRecords.SingleAsync(TestContext.Current.CancellationToken);
        IssuanceRecord secondRead = await second.IssuanceRecords.SingleAsync(TestContext.Current.CancellationToken);
        Order firstOrder = Claiming("first", OrderStatus.Pending, now.AddDays(7), ForAuthorization("a1", AuthorizationStatus.Pending, now.AddHours(2)));
        Order secondOrder = Claiming("second", OrderStatus.Pending, now.AddDays(7), ForAuthorization("a2", AuthorizationStatus.Pending, now.AddHours(2)));

        bool firstGranted = await new OrderStore(first, _database.Options()).TryAddWithRenewalExemptionAsync(firstOrder, firstRead, now, TestContext.Current.CancellationToken);
        bool secondGranted = await new OrderStore(second, _database.Options()).TryAddWithRenewalExemptionAsync(secondOrder, secondRead, now.AddSeconds(1), TestContext.Current.CancellationToken);

        Assert.True(firstGranted);
        Assert.False(secondGranted);
        Assert.Equal(now, firstRead.RenewalExemptionGrantedAtUtc);
        Assert.False(secondRead.IsRenewalExemptionGranted);
        Assert.Equal(EntityState.Unchanged, first.Entry(firstRead).State);
        Assert.DoesNotContain(second.ChangeTracker.Entries(), entry => entry.State is not EntityState.Unchanged);
        Assert.Equal(["first"], await RemainingAsync());

        await using AcmeDbContext reader = _database.NewContext();
        IssuanceRecord stored = await reader.IssuanceRecords.SingleAsync(TestContext.Current.CancellationToken);
        Assert.Equal(now, stored.RenewalExemptionGrantedAtUtc);
    }

    private static Order Claiming(string id, OrderStatus status, DateTime expiresAtUtc, params Authorization[] held) => new()
    {
        Id = id,
        AccountId = "account-1",
        IdentifierSetHash = TestHashes.LowercaseHex(id),
        Replaces = "claim-" + id,
        Status = status,
        Authorizations = [.. held],
        CreatedAtUtc = expiresAtUtc - Order.Lifetime,
        ExpiresAtUtc = expiresAtUtc,
    };

    private static IssuanceRecord Predecessor(DateTime issuedAtUtc) => new()
    {
        Id = "predecessor",
        OrderId = "order-predecessor",
        AccountId = "account-1",
        CertificationAuthorityName = "CONTOSO-ISSUING-CA",
        Identifiers = "dns:www.example.test",
        IdentifierSetHash = TestHashes.LowercaseHex("set-predecessor"),
        CertificateTemplateName = "AcmeWebServer",
        CertificateTemplateOid = "1.3.6.1.4.1.311.21.8.1000.1",
        TemplateRevision = 1,
        TemplateOverlapPeriod = TimeSpan.FromDays(42),
        RenewalWindowOpensAtUtc = issuedAtUtc.AddYears(1).AddDays(-42),
        KeyAlgorithmOid = "1.2.840.10045.2.1 on curve 1.2.840.10045.3.1.7",
        RsaKeySize = 0,
        RequestedExtendedKeyUsages = "",
        ProfileNamed = false,
        ConfigurationString = "ca.example.test\\CONTOSO-ISSUING-CA",
        RequestId = 4711,
        SerialNumber = "1A01",
        CertificateThumbprint = TestHashes.UppercaseHex("thumbprint-predecessor"),
        CsrHash = TestHashes.LowercaseHex("csr-predecessor"),
        IssuedAtUtc = issuedAtUtc,
        NotAfterUtc = issuedAtUtc.AddYears(1),
    };

    private static Order Reusable(
        string id,
        Authorization authorization,
        string accountId = "account-1",
        string hash = "hash",
        string? oid = "1.3.6.1.4.1.311.21.8.1000.1",
        string? replaces = null,
        OrderStatus status = OrderStatus.Pending,
        DateTime? created = null,
        DateTime? expiresAt = null)
    {
        DateTime placed = created ?? new DateTime(2026, 3, 1, 12, 0, 0, DateTimeKind.Utc);

        return new Order
        {
            Id = id,
            AccountId = accountId,
            IdentifierSetHash = TestHashes.LowercaseHex(hash),
            CertificateTemplateName = "AcmeWebServer",
            CertificateTemplateOid = oid,
            Replaces = replaces,
            Status = status,
            Authorizations = [authorization],
            CreatedAtUtc = placed,
            ExpiresAtUtc = expiresAt ?? placed.AddDays(7),
        };
    }

    private static Authorization ForAuthorization(string id, AuthorizationStatus status, DateTime expiresAtUtc) => new()
    {
        CreatedAtUtc = expiresAtUtc - Authorization.PendingLifetime,
        Id = id,
        AccountId = "account-1",
        IdentifierType = IdentifierType.Dns,
        IdentifierValue = id + ".example.test",
        Status = status,
        ExpiresAtUtc = expiresAtUtc,
    };

    private static Order Held(string id, OrderStatus status, DateTime now, DateTime? failedAt, params Authorization[] held) => new()
    {
        Id = id,
        AccountId = "account-1",
        IdentifierSetHash = TestHashes.LowercaseHex(id),
        Status = status,
        FailedAtUtc = failedAt,
        Authorizations = [.. held],
        CreatedAtUtc = now,
        ExpiresAtUtc = now.AddDays(7),
    };

    private static Order Submitted(string id, DateTime submittedAtUtc, Authorization authorization) => new()
    {
        Id = id,
        AccountId = "account-1",
        IdentifierSetHash = TestHashes.LowercaseHex(id),
        Status = OrderStatus.Processing,
        SubmittedAtUtc = submittedAtUtc,
        Authorizations = [authorization],
        CreatedAtUtc = submittedAtUtc.AddMinutes(-1),
        ExpiresAtUtc = submittedAtUtc.AddDays(7),
    };

    private static Order Expired(string id, DateTime expiresAtUtc, Authorization authorization) => new()
    {
        Id = id,
        AccountId = "account-1",
        IdentifierSetHash = TestHashes.LowercaseHex("hash"),
        CertificationAuthorityName = "CONTOSO-ISSUING-CA",
        CertificateTemplateName = "AcmeWebServer",
        CertificateTemplateOid = "1.3.6.1.4.1.311.21.8.1000.1",
        Status = OrderStatus.Valid,
        Authorizations = [authorization],
        CreatedAtUtc = expiresAtUtc - Order.Lifetime,
        ExpiresAtUtc = expiresAtUtc,
    };

    private async Task<IReadOnlyList<string>> RemainingAsync()
    {
        await using AcmeDbContext context = _database.NewContext();

        return await context.Orders
            .OrderBy(order => order.ExpiresAtUtc)
            .Select(order => order.Id)
            .ToListAsync(TestContext.Current.CancellationToken);
    }
}
