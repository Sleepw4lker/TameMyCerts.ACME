using System.Data.Common;
using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Ports;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.Issuance;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Server.Tests.Issuance;

/// <summary>
/// Finalization at the edges the HTTP seam cannot reach: two finalizations of one Order that both
/// found it ready, on two nodes (ADR 0005), and another request changing an Authorization or the
/// Account between finalize reading them and writing the intent. Arranged directly in the
/// database, the way each request would have loaded it.
/// </summary>
public sealed class OrderFinalizationTests : IDisposable
{
    private const string OrderId = "order-1";

    private readonly TestDatabaseConnection _database = TestDatabaseConnection.Open();
    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(2026, 3, 1, 12, 0, 0, TimeSpan.Zero));
    private readonly FakeCertificationAuthorityClient _certificationAuthority = new();
    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly AcmeSigningKey _accountKey = AcmeSigningKey.Es256();
    private readonly FakeAuditSink _audit = new();
    private readonly FakeAdminEventSink _adminEvents = new();
    private readonly LogCapture _log = new();
    private readonly LoggerFactory _loggers;
    private readonly CertificationAuthorityReachabilityMonitor _reachability;
    private IReadOnlyList<string> _publishers = [Contoso];

    public OrderFinalizationTests()
    {
        _loggers = new LoggerFactory([_log]);
        _reachability = new(_audit, new CorrelationContext(NullLogger<CorrelationContext>.Instance), NullLogger<CertificationAuthorityReachabilityMonitor>.Instance, TimeProvider.System);
        _certificationAuthority.ConfigurationStrings[Contoso] = AcmeServerHarness.ConfigurationStringOf(Contoso);
        _certificationAuthority.ConfigurationStrings[Fabrikam] = AcmeServerHarness.ConfigurationStringOf(Fabrikam);

        using AcmeDbContext context = NewContext();
        _database.CreateSchema(context);
        DateTime now = _clock.GetUtcNow().UtcDateTime;
        Account account = new() { Id = "account-1", Thumbprint = TestHashes.Base64Url("thumbprint-1"), PublicKey = "{}", CreatedAtUtc = now, LastSeenAtUtc = now };
        Authorization authorization = new()
        {
            CreatedAtUtc = now,
            Id = "authorization-1",
            AccountId = account.Id,
            IdentifierType = IdentifierType.Dns,
            IdentifierValue = "www.example.test",
            Status = AuthorizationStatus.Valid,
            ExpiresAtUtc = now + Authorization.ValidLifetime,
        };
        context.Accounts.Add(account);
        context.Orders.Add(new Order
        {
            Id = OrderId,
            AccountId = account.Id,
            IdentifierSetHash = TestHashes.LowercaseHex("hash"),
            Authorizations = [authorization],
            CreatedAtUtc = now,
            ExpiresAtUtc = now + Order.Lifetime,
        });
        context.SaveChanges();
    }

    public void Dispose()
    {
        _loggers.Dispose();
        _database.Dispose();
        _certificationAuthority.Dispose();
        _key.Dispose();
        _accountKey.Dispose();
    }

    private AcmeDbContext NewContext() => _database.NewContext();

    private DbContextOptions<AcmeDbContext> ContextOptions()
    {
        DbContextOptionsBuilder<AcmeDbContext> options = new();
        _database.Configure(options);

        return options.Options;
    }

    private OrderFinalization Finalization(AcmeDbContext context)
    {
        OrderStore orders = new(context, ContextOptions());
        CorrelationContext correlation = new(NullLogger<CorrelationContext>.Instance);
        ILogger<OrderFinalization> logger = _loggers.CreateLogger<OrderFinalization>();

        return new(
            orders,
            new SubmissionDescription(
                new ChallengeStore(context),
                new TameMyCerts.Acme.Server.Protocol.AcmeUrls(Microsoft.Extensions.Options.Options.Create(new TameMyCerts.Acme.Server.Composition.AcmeServerOptions { BaseUrl = AcmeServerHarness.BaseUrl })),
                new StaticOptionsMonitor<IssuanceOptions>(new()),
                correlation),
            new ProfileCatalog(new StaticCatalog(_publishers)),
            new CertificationAuthorityChoice(_reachability),
            _reachability,
            _certificationAuthority,
            new CertificationAuthorityCallLimit(_clock),
            new RequestAgentSignature(
                new FakeRequestAgentCertificateStore(),
                new RequestAgentSigningConditions(
                    new TameMyCerts.Acme.Domain.Administration.AdminConditionTrackers(new TameMyCerts.Acme.Domain.Administration.AdminEventFloodControl(new FakeAdminEventSink(), _clock, NullLogger<TameMyCerts.Acme.Domain.Administration.AdminEventFloodControl>.Instance), _clock),
                    _clock),
                new TameMyCerts.Acme.Domain.BackgroundWork.DiscoveryRefreshRequest(),
                correlation,
                logger),
            new StaticOptionsMonitor<TameMyCerts.Acme.Server.Retention.RetentionOptions>(new()),
            _clock,
            new FinalizationOutcomeRecorder(
                orders,
                _certificationAuthority,
                new StaticOptionsMonitor<TameMyCerts.Acme.Server.Revocation.RevocationOptions>(new() { Enabled = true }),
                _clock,
                _audit,
                new TameMyCerts.Acme.Server.Administration.ManualCertificateActions(
                    new TameMyCerts.Acme.Domain.Administration.AdminEventFloodControl(_adminEvents, _clock, NullLogger<TameMyCerts.Acme.Domain.Administration.AdminEventFloodControl>.Instance),
                    new CorrelationContext(NullLogger<CorrelationContext>.Instance),
                    _clock),
                new CertificationAuthorityDenialMonitor(new TameMyCerts.Acme.Domain.Administration.AdminConditionTrackers(AdminEvents(), _clock), new CorrelationContext(NullLogger<CorrelationContext>.Instance)),
                new CertificationAuthorityAnswerMonitor(new TameMyCerts.Acme.Domain.Administration.AdminConditionTrackers(AdminEvents(), _clock), new CorrelationContext(NullLogger<CorrelationContext>.Instance)),
                new TameMyCerts.Acme.Domain.Administration.ClientFailureMonitor(new TameMyCerts.Acme.Domain.Administration.AdminConditionTrackers(
                    new TameMyCerts.Acme.Domain.Administration.AdminEventFloodControl(new FakeAdminEventSink(), _clock, NullLogger<TameMyCerts.Acme.Domain.Administration.AdminEventFloodControl>.Instance),
                    _clock),
                    () => 3),
                correlation,
                logger,
                NullLogger<OrphanedSubmissionWorkUnit>.Instance),
            logger);
    }

    private TameMyCerts.Acme.Domain.Administration.AdminEventFloodControl AdminEvents() =>
        new(new FakeAdminEventSink(), _clock, NullLogger<TameMyCerts.Acme.Domain.Administration.AdminEventFloodControl>.Instance);

    private CertificateSigningRequest Request() =>
        CertificateSigningRequest.Parse(CertificateSigningRequests.WithoutSubject(_key, "www.example.test"), new FakeKeyAlgorithmSupport()).Request!;

    private AccountKey Key => AccountKey.FromCanonicalJwk(_accountKey.Jwk);

    [Fact]
    public async Task The_second_of_two_finalizations_that_both_found_the_Order_ready_submits_nothing_and_sees_the_first_s_outcome()
    {
        await using AcmeDbContext first = NewContext();
        await using AcmeDbContext second = NewContext();
        Order stale = (await new OrderStore(first, ContextOptions()).FindByIdAsync(OrderId, TestContext.Current.CancellationToken))!;
        Order fresh = (await new OrderStore(second, ContextOptions()).FindByIdAsync(OrderId, TestContext.Current.CancellationToken))!;
        Account staleAccount = (await new AccountStore(first, _clock).FindByIdAsync("account-1", TestContext.Current.CancellationToken))!;
        Account freshAccount = (await new AccountStore(second, _clock).FindByIdAsync("account-1", TestContext.Current.CancellationToken))!;

        OrderFinalizationResult winner = await Finalization(second).FinalizeAsync(fresh, freshAccount, Key, Request(), RequestOrigin.None, TestContext.Current.CancellationToken);
        OrderFinalizationResult loser = await Finalization(first).FinalizeAsync(stale, staleAccount, Key, Request(), RequestOrigin.None, TestContext.Current.CancellationToken);

        Assert.False(winner.IsRefused);
        Assert.False(loser.IsRefused);
        Assert.Equal(OrderStatus.Valid, fresh.Status);
        Assert.Equal(OrderStatus.Valid, stale.Status);
        Assert.Equal(fresh.CertificateId, stale.CertificateId);
        Assert.Single(_certificationAuthority.Submissions);
        AuditEvent issued = Assert.Single(_audit.Of(AuditEvents.CertificateIssued));
        Assert.Equal(TestHashes.Base64Url("thumbprint-1"), issued.Field(AuditFieldNames.AccountThumbprint));
        Assert.Equal("account-1", issued.Field(AuditFieldNames.AccountId));
    }

    [Fact]
    public async Task An_Authorization_its_Account_deactivated_after_finalize_read_it_stops_the_submission()
    {
        (OrderFinalizationResult result, Order order) = await FinalizeWhileAsync(context =>
            context.Authorizations.Single().Deactivate());

        await AssertNothingSubmittedAsync(result, order);
    }

    [Fact]
    public async Task An_Authorization_a_third_party_revocation_revoked_after_finalize_read_it_stops_the_submission()
    {
        (OrderFinalizationResult result, Order order) = await FinalizeWhileAsync(context =>
            context.Authorizations.Single().Revoke());

        await AssertNothingSubmittedAsync(result, order);
    }

    [Fact]
    public async Task An_Account_deactivated_after_finalize_read_it_stops_the_submission_and_is_told_it_is_deactivated()
    {
        (OrderFinalizationResult result, Order order) = await FinalizeWhileAsync(context =>
            context.Accounts.Single().Deactivate());

        Assert.True(result.IsRefused);
        Assert.Equal(AcmeProblemTypes.Unauthorized, result.Problem.Type);
        Assert.Equal("The Account is deactivated.", result.Problem.Detail);
        Assert.Empty(_certificationAuthority.Submissions);
        Assert.Empty(_audit.Of(AuditEvents.CertificateIssued));
        await AssertStoredAsPendingAsync();
        Assert.Equal(OrderStatus.Ready, order.StatusAt(_clock.GetUtcNow().UtcDateTime));
    }

    [Fact]
    public async Task An_Account_key_change_after_finalize_read_it_is_no_reason_to_refuse_and_the_Order_is_submitted_once()
    {
        (OrderFinalizationResult result, Order order) = await FinalizeWhileAsync(context =>
            context.Accounts.Single().ChangeKey(TestHashes.Base64Url("thumbprint-2"), "{}"));

        Assert.False(result.IsRefused);
        Assert.Equal(OrderStatus.Valid, order.Status);
        Assert.Single(_certificationAuthority.Submissions);
        Assert.Single(_audit.Of(AuditEvents.CertificateIssued));
    }

    [Fact]
    public async Task Finalizations_of_two_Orders_that_share_an_Authorization_both_submit()
    {
        // Checking an Authorization at the intent save writes nothing to it, so a second Order's
        // finalization that read the same Authorization is not taken for a lost race.
        await using (AcmeDbContext arrange = NewContext())
        {
            DateTime now = _clock.GetUtcNow().UtcDateTime;
            arrange.Orders.Add(new Order
            {
                Id = "order-2",
                AccountId = "account-1",
                IdentifierSetHash = TestHashes.LowercaseHex("hash"),
                Authorizations = [arrange.Authorizations.Single()],
                CreatedAtUtc = now,
                ExpiresAtUtc = now + Order.Lifetime,
            });
            await arrange.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        await using AcmeDbContext first = NewContext();
        await using AcmeDbContext second = NewContext();
        Order one = (await new OrderStore(first, ContextOptions()).FindByIdAsync(OrderId, TestContext.Current.CancellationToken))!;
        Order two = (await new OrderStore(second, ContextOptions()).FindByIdAsync("order-2", TestContext.Current.CancellationToken))!;
        Account firstAccount = (await new AccountStore(first, _clock).FindByIdAsync("account-1", TestContext.Current.CancellationToken))!;
        Account secondAccount = (await new AccountStore(second, _clock).FindByIdAsync("account-1", TestContext.Current.CancellationToken))!;

        Assert.False((await Finalization(second).FinalizeAsync(two, secondAccount, Key, Request(), RequestOrigin.None, TestContext.Current.CancellationToken)).IsRefused);
        Assert.False((await Finalization(first).FinalizeAsync(one, firstAccount, Key, Request(), RequestOrigin.None, TestContext.Current.CancellationToken)).IsRefused);

        Assert.Equal(OrderStatus.Valid, one.Status);
        Assert.Equal(OrderStatus.Valid, two.Status);
        Assert.Equal(2, _certificationAuthority.Submissions.Count);
    }

    [Fact]
    public async Task An_Order_the_orphan_sweep_failed_before_the_next_Certification_Authority_is_tried_is_submitted_nowhere_else()
    {
        // The first Certification Authority's failure took longer than the sweep waits: the save
        // that rewrites the intent for the next one is lost, and the Order reloads as failed.
        _publishers = [Contoso, Fabrikam];
        int submissions = 0;
        _certificationAuthority.WhileSubmitting = _ => ++submissions == 1
            ? throw new EnrollmentRefusedException("The Certification Authority denied the Enroll permission.")
            : Task.CompletedTask;

        (OrderFinalizationResult result, Order order) = await FinalizeWhileAsync(SweepFails, at: TheSwitchToTheNextCertificationAuthority);

        await AssertLeftAsTheSweepFailedItAsync(result, order);
        AssertWarned($"Order {OrderId} was not submitted to Certification Authority ", "it is now invalid.");
    }

    [Fact]
    public async Task An_Order_the_orphan_sweep_failed_before_the_next_Certification_Authority_is_tried_is_not_made_ready_again_when_none_is_reached()
    {
        // As above, but every Certification Authority is unreachable, the outcome that leaves an
        // Order ready: one the sweep failed stays failed, and the client is not told it is ready.
        // Each attempt is recorded before it fails, so the count shows how many were made.
        _publishers = [Contoso, Fabrikam];
        _certificationAuthority.WhileSubmitting = _ => throw new CertificationAuthorityUnreachableException("The RPC server is unavailable.");

        (OrderFinalizationResult result, Order order) = await FinalizeWhileAsync(SweepFails, at: TheSwitchToTheNextCertificationAuthority);

        await AssertLeftAsTheSweepFailedItAsync(result, order);
        AssertWarned($"Order {OrderId} was not submitted to Certification Authority ", "it is now invalid.");
    }

    [Fact]
    public async Task An_Order_the_orphan_sweep_failed_while_its_only_Certification_Authority_was_unreachable_is_not_made_ready_again()
    {
        _certificationAuthority.SubmitFailure = new CertificationAuthorityUnreachableException("The RPC server is unavailable.");

        (OrderFinalizationResult result, Order order) = await FinalizeWhileAsync(SweepFails, at: TheReturnToPending);

        Assert.Equal(OrderFinalizationResult.Completed, result);
        Assert.Equal(OrderStatus.Invalid, order.StatusAt(_clock.GetUtcNow().UtcDateTime));
        await AssertStoredAsTheSweepFailedItAsync();
        AssertWarned($"Order {OrderId} reached no Certification Authority, but was not made ready again: another writer", "it is now invalid.");
    }

    private const string Contoso = "CONTOSO-ISSUING-CA";

    private const string Fabrikam = "FABRIKAM-ISSUING-CA";

    private const string SweepDetail = "The ACME Server lost track of this Order's submission to the Certification Authority. Place a new Order.";

    /// <summary>What the orphan sweep does to an Order whose submission outlived <see cref="Order.SubmissionTimeout"/>.</summary>
    private void SweepFails(AcmeDbContext context) =>
        context.Orders.Single().Fail(
            new OrderError(AcmeProblemTypes.ServerInternal, SweepDetail),
            _clock.GetUtcNow().UtcDateTime + Order.SubmissionTimeout);

    /// <summary>The administrator is told, once, that another writer got to the Order first, and what it is now.</summary>
    private void AssertWarned(string start, string end)
    {
        LogCaptureEntry entry = Assert.Single(_log.Entries, line => line.Message.Contains("another writer", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Warning, entry.Level);
        Assert.StartsWith(start, entry.Message, StringComparison.Ordinal);
        Assert.Contains(end, entry.Message, StringComparison.Ordinal);
    }

    private async Task AssertLeftAsTheSweepFailedItAsync(OrderFinalizationResult result, Order order)
    {
        Assert.Equal(OrderFinalizationResult.Completed, result);
        Assert.Equal(OrderStatus.Invalid, order.Status);
        Assert.Equal(SweepDetail, order.Error!.Detail);
        Assert.Single(_certificationAuthority.Submissions);
        Assert.Empty(_certificationAuthority.Revocations);
        Assert.Empty(_audit.Of(AuditEvents.CertificateIssued));
        await AssertStoredAsTheSweepFailedItAsync();
    }

    private async Task AssertStoredAsTheSweepFailedItAsync()
    {
        await using AcmeDbContext reader = NewContext();
        Order stored = await reader.Orders.SingleAsync(order => order.Id == OrderId, TestContext.Current.CancellationToken);
        Assert.Equal(OrderStatus.Invalid, stored.Status);
        Assert.Equal(SweepDetail, stored.Error!.Detail);
        Assert.Null(stored.CertificateId);
        Assert.NotNull(stored.SubmittedAtUtc);
        Assert.Empty(await reader.IssuanceRecords.ToListAsync(TestContext.Current.CancellationToken));
    }

    /// <summary>The save that writes the intent to submit: the Order going from pending to processing.</summary>
    private static bool TheIntent(EntityEntry<Order> entry) =>
        entry.Entity.Status is OrderStatus.Processing && entry.Property(order => order.Status).OriginalValue is OrderStatus.Pending;

    /// <summary>The save that rewrites the intent for the next Certification Authority tried.</summary>
    private static bool TheSwitchToTheNextCertificationAuthority(EntityEntry<Order> entry) =>
        entry.Entity.Status is OrderStatus.Processing
        && entry.Property(order => order.Status).OriginalValue is OrderStatus.Processing
        && entry.Property(order => order.CertificationAuthorityName).IsModified;

    /// <summary>The save that takes the intent back once no Certification Authority was reached.</summary>
    private static bool TheReturnToPending(EntityEntry<Order> entry) =>
        entry.Entity.Status is OrderStatus.Pending && entry.Property(order => order.Status).OriginalValue is OrderStatus.Processing;

    /// <summary>
    /// Finalizes the Order in a context in which the save <paramref name="at"/> picks, by default the
    /// intent save, is preceded by <paramref name="change"/>, committed through a context of its own:
    /// another writer's change, landing after this finalization read the Order, its Authorizations
    /// and the Account and before that save.
    /// </summary>
    private async Task<(OrderFinalizationResult Result, Order Order)> FinalizeWhileAsync(
        Action<AcmeDbContext> change,
        Func<EntityEntry<Order>, bool>? at = null)
    {
        ChangeCommittedBefore interceptor = new(at ?? TheIntent, NewContext, change);
        DbContextOptionsBuilder<AcmeDbContext> options = new();
        _database.Configure(options);
        options.AddInterceptors(interceptor);
        await using AcmeDbContext context = new(options.Options);
        Order order = (await new OrderStore(context, ContextOptions()).FindByIdAsync(OrderId, TestContext.Current.CancellationToken))!;
        Account account = (await new AccountStore(context, _clock).FindByIdAsync("account-1", TestContext.Current.CancellationToken))!;

        OrderFinalizationResult result = await Finalization(context).FinalizeAsync(order, account, Key, Request(), RequestOrigin.None, TestContext.Current.CancellationToken);

        Assert.True(interceptor.Fired);

        return (result, order);
    }

    private async Task AssertNothingSubmittedAsync(OrderFinalizationResult result, Order order)
    {
        Assert.False(result.IsRefused);
        Assert.Equal(OrderStatus.Invalid, order.StatusAt(_clock.GetUtcNow().UtcDateTime));
        Assert.Empty(_certificationAuthority.Submissions);
        Assert.Empty(_audit.Of(AuditEvents.CertificateIssued));
        await AssertStoredAsPendingAsync();
    }

    private async Task AssertStoredAsPendingAsync()
    {
        await using AcmeDbContext reader = NewContext();
        Order stored = await reader.Orders.SingleAsync(order => order.Id == OrderId, TestContext.Current.CancellationToken);
        Assert.Equal(OrderStatus.Pending, stored.Status);
        Assert.Null(stored.SubmittedAtUtc);
    }

    /// <summary>
    /// Before the first save with an Order entry that <paramref name="isTheSave"/> picks, and once,
    /// commits a change through a context of its own. It runs before the save sends anything, so it
    /// holds no lock the change could wait on.
    /// </summary>
    private sealed class ChangeCommittedBefore(
        Func<EntityEntry<Order>, bool> isTheSave,
        Func<AcmeDbContext> newContext,
        Action<AcmeDbContext> change) : SaveChangesInterceptor
    {
        public bool Fired { get; private set; }

        public override async ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default)
        {
            if (!Fired && eventData.Context!.ChangeTracker.Entries<Order>().Any(isTheSave))
            {
                Fired = true;
                await using AcmeDbContext other = newContext();
                change(other);
                await other.SaveChangesAsync(cancellationToken);
            }

            return result;
        }
    }

    [Fact]
    public async Task A_Replacement_Claim_that_names_no_certificate_adds_no_replaces_attribute()
    {
        await using AcmeDbContext context = NewContext();
        Order order = (await new OrderStore(context, ContextOptions()).FindByIdAsync(OrderId, TestContext.Current.CancellationToken))!;
        order.Replaces = "not-a-certificate-identifier";
        Account account = (await new AccountStore(context, _clock).FindByIdAsync("account-1", TestContext.Current.CancellationToken))!;

        await Finalization(context).FinalizeAsync(order, account, Key, Request(), RequestOrigin.None, TestContext.Current.CancellationToken);

        CertificateSubmission submission = Assert.Single(_certificationAuthority.Submissions);
        Assert.DoesNotContain(submission.Attributes!, attribute => attribute.Name == RequestAttributeNames.Replaces);
        Assert.Contains(submission.Attributes!, attribute => attribute.Line == "TmcAcmeValidations:unknown");
    }

    [Fact]
    public async Task After_a_save_that_committed_but_threw_the_context_holds_nothing_unsaved_and_a_further_save_writes_nothing()
    {
        // A save whose commit was not acknowledged throws before EF Core accepts its changes, so
        // the request's context still holds the Issuance Record as one to insert. Once the record
        // is found stored, the context must agree, or a later save would insert it a second time.
        CommitAcknowledgementLost lost = new();
        DbContextOptionsBuilder<AcmeDbContext> options = new();
        _database.Configure(options);
        options.AddInterceptors(lost);
        await using AcmeDbContext context = new(options.Options);
        Order order = (await new OrderStore(context, ContextOptions()).FindByIdAsync(OrderId, TestContext.Current.CancellationToken))!;
        Account account = (await new AccountStore(context, _clock).FindByIdAsync("account-1", TestContext.Current.CancellationToken))!;

        OrderFinalizationResult result = await Finalization(context).FinalizeAsync(order, account, Key, Request(), RequestOrigin.None, TestContext.Current.CancellationToken);

        Assert.True(lost.Thrown);
        Assert.False(result.IsRefused);
        Assert.Equal(OrderStatus.Valid, order.Status);
        Assert.DoesNotContain(context.ChangeTracker.Entries(), entry => entry.State is EntityState.Added or EntityState.Modified or EntityState.Deleted);
        Assert.Equal(0, await context.SaveChangesAsync(TestContext.Current.CancellationToken));
        Assert.Empty(_certificationAuthority.Revocations);
        await using AcmeDbContext reader = NewContext();
        IssuanceRecord record = await reader.IssuanceRecords.SingleAsync(TestContext.Current.CancellationToken);
        Assert.Equal(order.CertificateId, record.Id);
        Assert.Equal(OrderStatus.Valid, (await reader.Orders.SingleAsync(TestContext.Current.CancellationToken)).Status);
    }

    /// <summary>
    /// Throws from the commit of the save that carries a new Issuance Record, once the database
    /// has committed it: what a connection dropped before the acknowledgement throws, before
    /// EF Core has accepted the changes it saved.
    /// </summary>
    private sealed class CommitAcknowledgementLost : DbTransactionInterceptor
    {
        public bool Thrown { get; private set; }

        public override Task TransactionCommittedAsync(
            DbTransaction transaction,
            TransactionEndEventData eventData,
            CancellationToken cancellationToken = default)
        {
            if (!Thrown && eventData.Context!.ChangeTracker.Entries<IssuanceRecord>().Any(entry => entry.State is EntityState.Added))
            {
                Thrown = true;

                throw new InvalidOperationException("A transport-level error has occurred when receiving results from the server.");
            }

            return Task.CompletedTask;
        }
    }

    /// <summary>The Certification Authorities named, each publishing the one Certificate Template.</summary>
    private sealed class StaticCatalog(IReadOnlyList<string> publishers) : ICertificationAuthorityCatalog
    {
        public IReadOnlyList<Domain.Directory.CertificationAuthority> CertificationAuthorities { get; } =
        [
            .. publishers.Select(name => new Domain.Directory.CertificationAuthority(
                name,
                EnrollPermitted: true,
                [
                    new CertificateTemplate(
                        "AcmeWebServer",
                        TestOids.For("AcmeWebServer"),
                        "ACME Web Server",
                        EnrollPermitted: true,
                        IsOfflineTemplate: true,
                        RequiresManagerApproval: false,
                        MajorRevision: 3,
                        OverlapPeriod: TimeSpan.FromDays(42),
                        SchemaVersion: 4,
                        UsesLegacyProvider: false,
                        IsCertificationAuthorityTemplate: false,
                        ExtendedKeyUsages: new HashSet<string> { CertificateTemplateSpec.ServerAuthentication },
                        Key: new TemplateKeyRequirement("ECDSA_P256", KeyAlgorithm.EcdsaP256, 256, VerifiableOnThisHost: true),
                        RequestAgentSignature: RequestAgentSignatureRequirement.None,
                        SupersededTemplates: new HashSet<string>()),
                ])),
        ];
    }
}
