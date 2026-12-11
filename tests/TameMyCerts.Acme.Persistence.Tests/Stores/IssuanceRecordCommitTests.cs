using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Persistence.Tests.Stores;

/// <summary>
/// Recording an issuance (<see cref="OrderStore.TryRecordIssuanceAsync"/>): the Chain Certificates
/// in statements of their own first, then the Issuance Record, its cached chain, the Order going
/// valid and the Predecessor Certificate's mark in one save. Which way it ended is the caller's to
/// act on, and the request's context is left holding what the database holds, whichever it was:
/// stored, lost to another writer, not stored, or stored by a save that threw (ADR 0061).
/// </summary>
public sealed class IssuanceRecordCommitTests : IDisposable
{
    private const string OrderId = "order-1";
    private const string PredecessorId = "predecessor";
    private const string PredecessorIssuerKeyIdentifier = "0A0B0C";
    private const string PredecessorSerialNumber = "1F";

    private static readonly ChainCertificate s_issuing = ChainCertificate.Of([0x30, 0x03, 0x02, 0x01, 0x01]);
    private static readonly ChainCertificate s_policy = ChainCertificate.Of([0x30, 0x03, 0x02, 0x01, 0x02]);

    private readonly TestDatabase _database = new();
    private readonly RecordingLogger _logger = new();

    public void Dispose() => _database.Dispose();

    private DateTime Now => _database.Clock.GetUtcNow().UtcDateTime;

    private static PredecessorCertificateId Predecessor => new(PredecessorIssuerKeyIdentifier, PredecessorSerialNumber);

    private OrderStore Store(AcmeDbContext context, params IInterceptor[] interceptors)
    {
        DbContextOptionsBuilder<AcmeDbContext> options = new();
        _database.Configure(options);
        options.AddInterceptors(interceptors);

        return new OrderStore(context, options.Options);
    }

    private AcmeDbContext Context(params IInterceptor[] interceptors)
    {
        DbContextOptionsBuilder<AcmeDbContext> options = new();
        _database.Configure(options);
        options.AddInterceptors(interceptors);

        return new AcmeDbContext(options.Options);
    }

    private NewIssuanceRecord Issuance()
    {
        IssuanceRecord record = Record("record-1", Now, serialNumber: "2A", issuerKeyIdentifier: "0D0E0F");

        return new NewIssuanceRecord(
            record,
            CachedChain.Of(record, [0x30, 0x00], [s_issuing, s_policy], Order.Lifetime),
            [s_issuing, s_policy],
            TemplateRevisionDiffers: false);
    }

    private static IssuanceRecord Record(string id, DateTime issuedAtUtc, string serialNumber, string issuerKeyIdentifier) => new()
    {
        Id = id,
        OrderId = OrderId,
        AccountId = "account-1",
        CertificationAuthorityName = "CONTOSO-ISSUING-CA",
        Identifiers = "dns:www.example.test",
        IdentifierSetHash = TestHashes.LowercaseHex("set"),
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
        SerialNumber = serialNumber,
        IssuerKeyIdentifier = issuerKeyIdentifier,
        CertificateThumbprint = TestHashes.UppercaseHex("thumbprint-" + id),
        CsrHash = TestHashes.LowercaseHex("csr-" + id),
        IssuedAtUtc = issuedAtUtc,
        NotAfterUtc = issuedAtUtc.AddYears(1),
    };

    /// <summary>A processing Order, as the intent to submit left it, and optionally the Predecessor Certificate's record.</summary>
    private async Task SeedAsync(bool withPredecessor = false, DateTime? predecessorReplacedAt = null)
    {
        await using AcmeDbContext arrange = _database.NewContext();
        arrange.Accounts.Add(new Account { Id = "account-1", Thumbprint = TestHashes.Base64Url("thumbprint-1"), PublicKey = "{}", CreatedAtUtc = Now, LastSeenAtUtc = Now });
        Order order = new()
        {
            Id = OrderId,
            AccountId = "account-1",
            IdentifierSetHash = TestHashes.LowercaseHex(OrderId),
            Replaces = withPredecessor ? "replaced" : null,
            Authorizations =
            [
                new Authorization
                {
                    CreatedAtUtc = Now,
                    Id = "authorization-1",
                    AccountId = "account-1",
                    IdentifierType = IdentifierType.Dns,
                    IdentifierValue = "www.example.test",
                    Status = AuthorizationStatus.Valid,
                    ExpiresAtUtc = Now.AddDays(30),
                },
            ],
            CreatedAtUtc = Now,
            ExpiresAtUtc = Now.AddDays(7),
        };
        order.BeginSubmission(TestHashes.LowercaseHex("csr"), "CONTOSO-ISSUING-CA", Now);
        arrange.Orders.Add(order);

        if (withPredecessor)
        {
            IssuanceRecord predecessor = Record(PredecessorId, Now.AddDays(-300), PredecessorSerialNumber, PredecessorIssuerKeyIdentifier);

            if (predecessorReplacedAt is DateTime replacedAt)
            {
                predecessor.MarkReplaced(replacedAt);
            }

            arrange.IssuanceRecords.Add(predecessor);
        }

        await arrange.SaveChangesAsync(TestContext.Current.CancellationToken);
    }

    private static async Task<Order> LoadAsync(AcmeDbContext context) =>
        await context.Orders.Include(order => order.Authorizations).SingleAsync(order => order.Id == OrderId, TestContext.Current.CancellationToken);

    private static void AssertNothingPending(AcmeDbContext context) =>
        Assert.DoesNotContain(context.ChangeTracker.Entries(), entry => entry.State is EntityState.Added or EntityState.Modified or EntityState.Deleted);

    private async Task<int> StoredChainCertificatesAsync()
    {
        await using AcmeDbContext reader = _database.NewContext();

        return await reader.ChainCertificates.CountAsync(TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task An_issuance_is_recorded_with_its_cached_chain_its_Chain_Certificates_and_the_Order_going_valid()
    {
        await SeedAsync();
        await using AcmeDbContext context = _database.NewContext();
        Order order = await LoadAsync(context);
        NewIssuanceRecord issuance = Issuance();

        IssuanceRecordCommit commit = await Store(context).TryRecordIssuanceAsync(order, issuance, null, _database.Clock, _logger, TestContext.Current.CancellationToken);

        Assert.Equal(new IssuanceRecordCommit.Recorded(null), commit);
        Assert.Equal(OrderStatus.Valid, order.Status);
        Assert.Equal("record-1", order.CertificateId);
        AssertNothingPending(context);
        Assert.Empty(_logger.Entries);
        await using AcmeDbContext reader = _database.NewContext();
        Assert.Equal("record-1", (await reader.IssuanceRecords.SingleAsync(TestContext.Current.CancellationToken)).Id);
        CachedChain cachedChain = await reader.CachedChains.SingleAsync(TestContext.Current.CancellationToken);
        Assert.Equal("record-1", cachedChain.IssuanceRecordId);
        Assert.Equal(OrderStatus.Valid, (await reader.Orders.SingleAsync(TestContext.Current.CancellationToken)).Status);
        Assert.Equal(2, await StoredChainCertificatesAsync());
    }

    [Fact]
    public async Task The_Chain_Certificates_are_stored_each_in_a_statement_of_its_own_before_the_Orders_save()
    {
        await SeedAsync();
        SentStatements sent = new();
        await using AcmeDbContext context = Context(sent);
        Order order = await LoadAsync(context);
        sent.Texts.Clear();

        await Store(context, sent).TryRecordIssuanceAsync(order, Issuance(), null, _database.Clock, _logger, TestContext.Current.CancellationToken);

        List<string> writes = [.. sent.Texts.Where(text => text.Contains("INSERT ", StringComparison.Ordinal) || text.Contains("UPDATE ", StringComparison.Ordinal))];
        int chainCertificates = writes.Count(write => write.Contains("ChainCertificates", StringComparison.Ordinal));
        int orders = writes.FindIndex(write => write.Contains("Orders", StringComparison.Ordinal));
        Assert.Equal(2, chainCertificates);
        Assert.Equal(chainCertificates, writes.FindIndex(write => !write.Contains("ChainCertificates", StringComparison.Ordinal)));
        Assert.True(orders >= chainCertificates);
        Assert.DoesNotContain(writes.Take(chainCertificates), write => write.Contains("IssuanceRecords", StringComparison.Ordinal) || write.Contains("Orders", StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_Predecessor_Certificate_is_marked_replaced_in_the_same_save_and_handed_back()
    {
        await SeedAsync(withPredecessor: true);
        await using AcmeDbContext context = _database.NewContext();
        Order order = await LoadAsync(context);
        _database.Clock.Advance(TimeSpan.FromMinutes(3));

        IssuanceRecordCommit commit = await Store(context).TryRecordIssuanceAsync(order, Issuance(), Predecessor, _database.Clock, _logger, TestContext.Current.CancellationToken);

        IssuanceRecord predecessor = Assert.IsType<IssuanceRecordCommit.Recorded>(commit).Predecessor!;
        Assert.Equal(PredecessorId, predecessor.Id);
        Assert.Equal(Now, predecessor.ReplacedAtUtc);
        await using AcmeDbContext reader = _database.NewContext();
        IssuanceRecord stored = await reader.IssuanceRecords.SingleAsync(record => record.Id == PredecessorId, TestContext.Current.CancellationToken);
        Assert.Equal(Now, stored.ReplacedAtUtc);
    }

    [Fact]
    public async Task A_Predecessor_Certificate_replaced_already_keeps_the_first_answer()
    {
        DateTime first = Now.AddDays(-1);
        await SeedAsync(withPredecessor: true, predecessorReplacedAt: first);
        await using AcmeDbContext context = _database.NewContext();
        Order order = await LoadAsync(context);

        IssuanceRecordCommit commit = await Store(context).TryRecordIssuanceAsync(order, Issuance(), Predecessor, _database.Clock, _logger, TestContext.Current.CancellationToken);

        Assert.Equal(first, Assert.IsType<IssuanceRecordCommit.Recorded>(commit).Predecessor!.ReplacedAtUtc);
        await using AcmeDbContext reader = _database.NewContext();
        Assert.Equal(first, (await reader.IssuanceRecords.SingleAsync(record => record.Id == PredecessorId, TestContext.Current.CancellationToken)).ReplacedAtUtc);
    }

    [Fact]
    public async Task A_Predecessor_Certificate_no_longer_on_record_leaves_nothing_to_mark()
    {
        await SeedAsync();
        await using AcmeDbContext context = _database.NewContext();
        Order order = await LoadAsync(context);

        IssuanceRecordCommit commit = await Store(context).TryRecordIssuanceAsync(order, Issuance(), Predecessor, _database.Clock, _logger, TestContext.Current.CancellationToken);

        Assert.Equal(new IssuanceRecordCommit.Recorded(null), commit);
        Assert.Equal(OrderStatus.Valid, order.Status);
    }

    [Fact]
    public async Task An_Order_another_writer_settled_first_records_nothing_and_is_reloaded_as_that_writer_left_it()
    {
        // The orphan sweep failed the Order as lost while the submission was in flight.
        await SeedAsync();
        await using AcmeDbContext context = _database.NewContext();
        Order order = await LoadAsync(context);

        await using (AcmeDbContext sweep = _database.NewContext())
        {
            Order swept = await LoadAsync(sweep);
            swept.Fail(new OrderError("urn:ietf:params:acme:error:serverInternal", "lost"), Now);
            await sweep.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        IssuanceRecordCommit commit = await Store(context).TryRecordIssuanceAsync(order, Issuance(), null, _database.Clock, _logger, TestContext.Current.CancellationToken);

        Assert.IsType<IssuanceRecordCommit.LostToAnotherWriter>(commit);
        Assert.Equal(OrderStatus.Invalid, order.Status);
        AssertNothingPending(context);
        Assert.Empty(_logger.Entries);
        await using AcmeDbContext reader = _database.NewContext();
        Assert.Empty(await reader.IssuanceRecords.ToListAsync(TestContext.Current.CancellationToken));
        Assert.Empty(await reader.CachedChains.ToListAsync(TestContext.Current.CancellationToken));
        Assert.Equal(2, await StoredChainCertificatesAsync());
    }

    [Fact]
    public async Task A_save_that_failed_records_nothing_discards_what_it_left_pending_and_says_so()
    {
        await SeedAsync(withPredecessor: true);
        await using AcmeDbContext context = _database.NewContext();
        Order order = await LoadAsync(context);
        await TestDatabase.RefuseWritesAsync(context, "CachedChains", "INSERT", "disk full", TestContext.Current.CancellationToken);

        IssuanceRecordCommit commit = await Store(context).TryRecordIssuanceAsync(order, Issuance(), Predecessor, _database.Clock, _logger, TestContext.Current.CancellationToken);

        DbUpdateException thrown = Assert.IsType<DbUpdateException>(Assert.IsType<IssuanceRecordCommit.NotRecorded>(commit).Exception);
        Assert.Contains("disk full", thrown.InnerException?.Message, StringComparison.Ordinal);
        Assert.Equal(OrderStatus.Processing, order.Status);
        AssertNothingPending(context);
        LogEntry notSaved = Assert.Single(_logger.Entries);
        Assert.Equal(LogLevel.Error, notSaved.Level);
        Assert.Equal("IssuanceRecordNotSaved", notSaved.EventName);
        Assert.Same(thrown, notSaved.Exception);
        Assert.Equal(
            "The Issuance Record of certificate 2A (request 4711) from Certification Authority CONTOSO-ISSUING-CA, issued for Order order-1, " +
            "could not be saved. The Order is failed, and revoking the certificate is attempted unless revocation is disabled.",
            notSaved.Message);
        await using AcmeDbContext reader = _database.NewContext();
        Assert.Equal(PredecessorId, (await reader.IssuanceRecords.SingleAsync(TestContext.Current.CancellationToken)).Id);
        Assert.Equal(OrderStatus.Processing, (await reader.Orders.SingleAsync(TestContext.Current.CancellationToken)).Status);
    }

    [Fact]
    public async Task A_save_that_threw_after_its_commit_is_recorded_and_its_changes_are_taken_as_saved()
    {
        await SeedAsync(withPredecessor: true);
        CommitAcknowledgementLost lost = new();
        await using AcmeDbContext context = Context(lost);
        Order order = await LoadAsync(context);

        IssuanceRecordCommit commit = await Store(context).TryRecordIssuanceAsync(order, Issuance(), Predecessor, _database.Clock, _logger, TestContext.Current.CancellationToken);

        Assert.True(lost.Thrown);
        Assert.Equal(PredecessorId, Assert.IsType<IssuanceRecordCommit.Recorded>(commit).Predecessor!.Id);
        Assert.Equal(OrderStatus.Valid, order.Status);
        AssertNothingPending(context);
        Assert.Equal(0, await context.SaveChangesAsync(TestContext.Current.CancellationToken));
        LogEntry savedDespiteFailure = Assert.Single(_logger.Entries);
        Assert.Equal(LogLevel.Warning, savedDespiteFailure.Level);
        Assert.Equal("IssuanceRecordSavedDespiteFailure", savedDespiteFailure.EventName);
        Assert.Equal(CommitAcknowledgementLost.Message, savedDespiteFailure.Exception?.Message);
        Assert.Equal(
            "The save of the Issuance Record of certificate 2A (request 4711) from Certification Authority CONTOSO-ISSUING-CA, issued for " +
            "Order order-1, reported a failure, but the record had been stored. The certificate is delivered and the Order is valid.",
            savedDespiteFailure.Message);
        await using AcmeDbContext reader = _database.NewContext();
        Assert.Equal(2, await reader.IssuanceRecords.CountAsync(TestContext.Current.CancellationToken));
        Assert.Equal(OrderStatus.Valid, (await reader.Orders.SingleAsync(TestContext.Current.CancellationToken)).Status);
    }

    [Fact]
    public async Task A_save_that_failed_while_the_record_cannot_be_looked_up_either_is_taken_as_not_recorded()
    {
        // An outage is far more common than a lost acknowledgement (ADR 0061).
        await SeedAsync();
        LookupFails lookup = new();
        await using AcmeDbContext context = _database.NewContext();
        Order order = await LoadAsync(context);
        await TestDatabase.RefuseWritesAsync(context, "CachedChains", "INSERT", "disk full", TestContext.Current.CancellationToken);

        IssuanceRecordCommit commit = await Store(context, lookup).TryRecordIssuanceAsync(order, Issuance(), null, _database.Clock, _logger, TestContext.Current.CancellationToken);

        Assert.True(lookup.Thrown);
        Assert.IsType<IssuanceRecordCommit.NotRecorded>(commit);
        AssertNothingPending(context);
        Assert.Equal(["IssuanceRecordNotChecked", "IssuanceRecordNotSaved"], _logger.Entries.Select(entry => entry.EventName));
        LogEntry notChecked = _logger.Entries[0];
        Assert.Equal(LogLevel.Warning, notChecked.Level);
        Assert.Equal(LookupFails.Message, notChecked.Exception?.Message);
        Assert.Equal(
            "Whether the Issuance Record of certificate 2A (request 4711) from Certification Authority CONTOSO-ISSUING-CA, issued for " +
            "Order order-1, was stored after its save reported a failure could not be checked. It is taken as not stored.",
            notChecked.Message);
    }

    [Fact]
    public async Task A_Chain_Certificate_that_could_not_be_stored_is_logged_and_costs_the_record_nothing()
    {
        await SeedAsync();
        await using AcmeDbContext context = _database.NewContext();
        Order order = await LoadAsync(context);
        await TestDatabase.RefuseWritesAsync(context, "ChainCertificates", "INSERT", "disk full", TestContext.Current.CancellationToken);

        IssuanceRecordCommit commit = await Store(context).TryRecordIssuanceAsync(order, Issuance(), null, _database.Clock, _logger, TestContext.Current.CancellationToken);

        Assert.Equal(new IssuanceRecordCommit.Recorded(null), commit);
        LogEntry notStored = Assert.Single(_logger.Entries);
        Assert.Equal(LogLevel.Warning, notStored.Level);
        Assert.Equal("ChainCertificateNotStored", notStored.EventName);
        Assert.IsType<DbUpdateException>(notStored.Exception);
        Assert.Equal(
            "A Chain Certificate of certificate 2A (request 4711) from Certification Authority CONTOSO-ISSUING-CA, issued for Order " +
            "order-1, could not be stored. The certificate was delivered and its Issuance Record is kept; a download of it is answered " +
            "from the Certification Authority instead of the cache.",
            notStored.Message);
        Assert.Equal(0, await StoredChainCertificatesAsync());
        await using AcmeDbContext reader = _database.NewContext();
        Assert.Single(await reader.CachedChains.ToListAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_Chain_Certificate_store_that_throws_is_logged_the_same_and_costs_the_record_nothing()
    {
        // A dropped connection while looking for the Chain Certificates already stored.
        await SeedAsync();
        ChainCertificateLookupFails lookup = new();
        await using AcmeDbContext context = Context(lookup);
        Order order = await LoadAsync(context);

        IssuanceRecordCommit commit = await Store(context).TryRecordIssuanceAsync(order, Issuance(), null, _database.Clock, _logger, TestContext.Current.CancellationToken);

        Assert.True(lookup.Thrown);
        Assert.Equal(new IssuanceRecordCommit.Recorded(null), commit);
        LogEntry notStored = Assert.Single(_logger.Entries);
        Assert.Equal("ChainCertificateNotStored", notStored.EventName);
        Assert.Equal(ChainCertificateLookupFails.Message, notStored.Exception?.Message);
        Assert.Equal(0, await StoredChainCertificatesAsync());
    }

    private sealed record LogEntry(LogLevel Level, string? EventName, string Message, Exception? Exception);

    /// <summary>Keeps every line written, as the finalization's logger would pass it on.</summary>
    private sealed class RecordingLogger : ILogger
    {
        public List<LogEntry> Entries { get; } = [];

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            Entries.Add(new LogEntry(logLevel, eventId.Name, formatter(state, exception), exception));
    }

    /// <summary>
    /// Throws from the commit of the save that carries a new Issuance Record, once the database
    /// has committed it: what a connection dropped before the acknowledgement throws.
    /// </summary>
    private sealed class CommitAcknowledgementLost : DbTransactionInterceptor
    {
        public const string Message = "A transport-level error has occurred when receiving results from the server.";

        public bool Thrown { get; private set; }

        public override Task TransactionCommittedAsync(
            DbTransaction transaction,
            TransactionEndEventData eventData,
            CancellationToken cancellationToken = default)
        {
            if (!Thrown && eventData.Context!.ChangeTracker.Entries<IssuanceRecord>().Any(entry => entry.State is EntityState.Added))
            {
                Thrown = true;

                throw new InvalidOperationException(Message);
            }

            return Task.CompletedTask;
        }
    }

    /// <summary>Throws from the query that looks for the Issuance Record on a context of its own: the database still unreachable.</summary>
    private sealed class LookupFails : DbCommandInterceptor
    {
        public const string Message = "The database could not be reached to look the record up.";

        public bool Thrown { get; private set; }

        public override ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default)
        {
            if (command.CommandText.Contains("IssuanceRecords", StringComparison.Ordinal))
            {
                Thrown = true;

                throw new InvalidOperationException(Message);
            }

            return base.ReaderExecutingAsync(command, eventData, result, cancellationToken);
        }
    }

    /// <summary>Throws, once, from the query that looks for the Chain Certificates already stored.</summary>
    private sealed class ChainCertificateLookupFails : DbCommandInterceptor
    {
        public const string Message = "The connection was dropped while looking for the Chain Certificates.";

        public bool Thrown { get; private set; }

        public override ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default)
        {
            if (!Thrown && command.CommandText.Contains("ChainCertificates", StringComparison.Ordinal))
            {
                Thrown = true;

                throw new InvalidOperationException(Message);
            }

            return base.ReaderExecutingAsync(command, eventData, result, cancellationToken);
        }
    }

    /// <summary>Keeps the text of every command sent, in the order sent.</summary>
    private sealed class SentStatements : DbCommandInterceptor
    {
        public List<string> Texts { get; } = [];

        public override ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default)
        {
            Texts.Add(command.CommandText);

            return base.ReaderExecutingAsync(command, eventData, result, cancellationToken);
        }

        public override ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default)
        {
            Texts.Add(command.CommandText);

            return base.NonQueryExecutingAsync(command, eventData, result, cancellationToken);
        }
    }
}
