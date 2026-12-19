using System.Collections.Concurrent;
using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Persistence.SqlServer;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// The Validation engine at the edges the HTTP seam cannot reach: another node getting there
/// first, a stop request mid-attempt, and a Challenge whose Authorization no longer needs it.
/// Arranged directly in the database, which is what the engine reads.
/// </summary>
public sealed class ValidationPoolTests : IDisposable
{
    private readonly TestDatabaseConnection _database = TestDatabaseConnection.Open();
    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(2026, 3, 1, 12, 0, 0, TimeSpan.Zero));
    private readonly FakeAuditSink _audit = new();
    private readonly FakeAdminEventSink _admin = new();
    private readonly RecordingFailedValidationCounter _failures = new();
    private readonly ValidationEngineMonitor _monitor = new();
    private readonly CorrelationContext _correlation = new(NullLogger<CorrelationContext>.Instance);
    private readonly Turns _turns = new();
    private readonly ValidationWake _wake = new();
    private readonly List<ServiceProvider> _providers = [];

    public ValidationPoolTests()
    {

        using AcmeDbContext context = NewContext();
        _database.CreateSchema(context);
        context.Accounts.Add(new Account
        {
            Id = "account-1",
            Thumbprint = TestHashes.Base64Url("thumbprint-1"),
            PublicKey = "{}",
            CreatedAtUtc = _clock.GetUtcNow().UtcDateTime,
            LastSeenAtUtc = _clock.GetUtcNow().UtcDateTime,
        });
        context.SaveChanges();
    }

    public void Dispose()
    {
        foreach (ServiceProvider provider in _providers)
        {
            provider.Dispose();
        }

        _turns.Dispose();
        _wake.Dispose();
        _database.Dispose();
    }

    private AcmeDbContext NewContext() => _database.NewContext();

    /// <summary>
    /// A context for the engine: for a look at the queue or for an attempt, which overlap. Each has
    /// a connection of its own, as on SQL Server: one SQLite connection cannot hold two
    /// transactions, nor be used from two threads, and the engine's saves and reads now run beside
    /// each other. The users still take turns, so that the in-memory database is never locked
    /// against one of them; on SQL Server this costs nothing.
    /// </summary>
    private AcmeDbContext NewAttemptContext(IInterceptor? failing = null)
    {
        DbContextOptionsBuilder<AcmeDbContext> builder = new();
        _database.ConfigureWithConnectionPerContext(builder);

        // A statement that fails does so before it takes its turn.
        if (failing is not null)
        {
            builder.AddInterceptors(failing);
        }

        builder.AddInterceptors(_turns);

        // Setting a context up registers functions on the connection, which cannot be done while
        // another context is using it.
        AcmeDbContext context = new(builder.Options);
        _turns.Take(context);

        try
        {
            _ = context.Database.GetDbConnection();
        }
        finally
        {
            _turns.Give(context);
        }

        return context;
    }

    /// <param name="validator">What every attempt validates with.</param>
    /// <param name="retryDelays">The retry schedule.</param>
    /// <param name="logger">What the engine logs to.</param>
    /// <param name="concurrency">How many attempts may run at once; one, unless the test is about running more.</param>
    /// <param name="offering">Makes the offering an attempt resolves from its scope, where a test needs to control it.</param>
    /// <param name="perAccount">How many attempts one Account may hold at once.</param>
    /// <param name="onContext">Runs whenever the engine opens a database context, for the queue or for an attempt.</param>
    /// <param name="defaultSchedule">Leaves the retry schedule unset, so that the default one applies.</param>
    /// <param name="interceptor">Sees every statement of the engine's contexts before they take their turn.</param>
    /// <param name="egressLogger">What the egress monitor logs each attempt it is handed to.</param>
    private ValidationPool Pool(
        IChallengeValidator validator,
        string[]? retryDelays = null,
        ILogger<ValidationPool>? logger = null,
        int concurrency = 1,
        Func<ChallengeOffering>? offering = null,
        int perAccount = 2,
        Action? onContext = null,
        bool defaultSchedule = false,
        IInterceptor? interceptor = null,
        ILogger<ValidationEgressMonitor>? egressLogger = null)
    {
        ServiceCollection services = new();
        services.AddScoped(_ =>
        {
            onContext?.Invoke();

            return NewAttemptContext(interceptor);
        });
        DbContextOptionsBuilder<AcmeDbContext> options = new();
        _database.ConfigureWithConnectionPerContext(options);
        services.AddSingleton(options.Options);
        services.AddScoped<ChallengeStore>();
        services.AddScoped<OrderStore>();
        services.AddScoped(_ => offering?.Invoke()
            ?? new ChallengeOffering([validator], ChallengeOffers.Every(Http01ChallengeValidator.ChallengeType)));
        ServiceProvider provider = services.BuildServiceProvider();
        _providers.Add(provider);

        return new ValidationPool(
            provider.GetRequiredService<IServiceScopeFactory>(),
            new StaticOptionsMonitor(new ValidationOptions
            {
                RetryDelays = defaultSchedule ? null : retryDelays ?? [],
                MaximumConcurrentAttempts = concurrency,
                MaximumConcurrentAttemptsPerAccount = perAccount,
            }),
            _clock,
            _wake,
            _audit,
            _failures,
            _monitor,
            _correlation,
            new ValidationEgressMonitor(new AdminConditionTrackers(new AdminEventFloodControl(_admin, _clock, NullLogger<AdminEventFloodControl>.Instance), _clock), _clock, egressLogger ?? NullLogger<ValidationEgressMonitor>.Instance),
            new UnhandledExceptionReporter(new AdminConditionTrackers(new AdminEventFloodControl(_admin, _clock, NullLogger<AdminEventFloodControl>.Instance), _clock)),
            new ClientFailureMonitor(new AdminConditionTrackers(new AdminEventFloodControl(_admin, _clock, NullLogger<AdminEventFloodControl>.Instance), _clock), () => 3),
            new DatabaseBusyMonitor(new AdminConditionTrackers(new AdminEventFloodControl(_admin, _clock, NullLogger<AdminEventFloodControl>.Instance), _clock), _correlation, DatabaseFailure.BusyReason),
            logger ?? NullLogger<ValidationPool>.Instance);
    }

    /// <summary>A processing http-01 Challenge that is due now, under an Authorization in the given state.</summary>
    private async Task<string> QueueChallengeAsync(
        AuthorizationStatus authorizationStatus,
        string suffix = "1",
        TimeSpan? overdue = null,
        int failedAttempts = 0)
    {
        await using AcmeDbContext context = NewContext();
        DateTime now = _clock.GetUtcNow().UtcDateTime;
        Authorization authorization = new()
        {
            CreatedAtUtc = now,
            Id = "authorization-" + suffix,
            AccountId = "account-1",
            IdentifierType = IdentifierType.Dns,
            IdentifierValue = $"host{suffix}.example.test",
            Status = authorizationStatus,
            ExpiresAtUtc = now + Authorization.PendingLifetime,
        };
        Challenge challenge = new()
        {
            CreatedAtUtc = now,
            Id = "challenge-" + suffix,
            AuthorizationId = authorization.Id,
            Type = Http01ChallengeValidator.ChallengeType,
            Token = "token-" + suffix,
            Status = ChallengeStatus.Processing,
            NextAttemptAtUtc = now - (overdue ?? TimeSpan.Zero),
            FailedAttempts = failedAttempts,
        };
        context.Authorizations.Add(authorization);
        context.Challenges.Add(challenge);
        await context.SaveChangesAsync(TestContext.Current.CancellationToken);

        return challenge.Id;
    }

    /// <summary>Reads a Challenge, taking its turn on the connection with the engine's own reads, which may be running.</summary>
    private async Task<Challenge> ReadChallengeAsync(string id)
    {
        await using AcmeDbContext context = NewAttemptContext();

        return await context.Challenges
            .Include(challenge => challenge.Authorization)
            .SingleAsync(challenge => challenge.Id == id, TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task Hands_the_validator_the_key_authorization_for_the_Account_that_owns_the_Authorization()
    {
        string id = await QueueChallengeAsync(AuthorizationStatus.Pending);
        StubValidator validator = new();

        await Pool(validator).RunOnceAsync(TestContext.Current.CancellationToken);
        Challenge challenge = await ReadChallengeAsync(id);

        Assert.Equal(
            new ChallengeValidationRequest(new Identifier(IdentifierType.Dns, "host1.example.test"), "token-1", "token-1." + TestHashes.Base64Url("thumbprint-1"), "account-1"),
            Assert.Single(validator.Requests));
        Assert.Equal(ChallengeStatus.Valid, challenge.Status);
        Assert.Equal(AuthorizationStatus.Valid, challenge.Authorization.Status);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(2)]
    public async Task Tells_the_validator_which_attempt_this_is_from_the_attempts_that_failed_before_it(int failedAttempts)
    {
        // The DNS challenges ask a different sixteen of a large zone's name server addresses on
        // each attempt (ADR 0007); the count the Challenge already keeps is the attempt number.
        _ = await QueueChallengeAsync(AuthorizationStatus.Pending, failedAttempts: failedAttempts);
        StubValidator validator = new();

        await Pool(validator).RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Equal(failedAttempts, Assert.Single(validator.Requests).Attempt);
    }

    [Theory]
    [InlineData(2, 2)]
    [InlineData(30, 7)]
    public async Task A_proof_that_ends_sooner_than_the_reuse_window_ends_the_Authorization_with_it(int proofDays, int expectedDays)
    {
        // A standing record stops authorizing at its persistUntil; a proof lasting longer than the
        // window is still only good for the window.
        string id = await QueueChallengeAsync(AuthorizationStatus.Pending);
        StubValidator validator = new() { Outcome = ChallengeValidationOutcome.SuccessUntil(_clock.GetUtcNow().UtcDateTime.AddDays(proofDays)) };

        await Pool(validator).RunOnceAsync(TestContext.Current.CancellationToken);
        Challenge challenge = await ReadChallengeAsync(id);

        Assert.Equal(AuthorizationStatus.Valid, challenge.Authorization.Status);
        Assert.Equal(_clock.GetUtcNow().UtcDateTime.AddDays(expectedDays), challenge.Authorization.ExpiresAtUtc);
    }

    [Theory]
    [InlineData(false, "success: address -, an earlier address failing as -, zone -.")]
    [InlineData(true, "refused: address 192.0.2.10, an earlier address failing as -, zone -.")]
    public async Task Every_attempt_is_handed_to_the_egress_monitor_with_how_it_ended(bool refused, string ended)
    {
        string id = await QueueChallengeAsync(AuthorizationStatus.Pending);
        RecordingLogger<ValidationEgressMonitor> egress = new();
        StubValidator validator = new()
        {
            Outcome = refused
                ? ChallengeValidationOutcome.Failure(TameMyCerts.Acme.Domain.AcmeProblemTypes.Connection, "refused") with
                {
                    Class = ValidationAttemptClass.Refused,
                    Address = System.Net.IPAddress.Parse("192.0.2.10"),
                }
                : ChallengeValidationOutcome.Success,
        };

        await Pool(validator, egressLogger: egress).RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Equal(
            $"Challenge {id} (http-01) for host1.example.test of Account account-1 was attempted and ended as {ended}",
            Assert.Single(egress.Messages));
    }

    [Fact]
    public async Task A_queued_Challenge_under_an_Authorization_another_Challenge_already_proved_goes_back_to_being_offered()
    {
        // A client that reads the authorization body must find a valid status and no error in it;
        // a sibling that lost the race is neither attempted nor failed.
        string id = await QueueChallengeAsync(AuthorizationStatus.Valid);
        StubValidator validator = new();
        RecordingLogger<ValidationPool> logger = new();

        await Pool(validator, logger: logger).RunOnceAsync(TestContext.Current.CancellationToken);
        Challenge challenge = await ReadChallengeAsync(id);

        Assert.Empty(validator.Requests);
        Assert.Equal(ChallengeStatus.Pending, challenge.Status);
        Assert.Null(challenge.NextAttemptAtUtc);
        Assert.Null(challenge.ErrorType);
        Assert.Equal(AuthorizationStatus.Valid, challenge.Authorization.Status);
        // Nor is it an Authorization failing: nothing is counted, audited or logged.
        Assert.Empty(_failures.Counted);
        Assert.Empty(_audit.Written);
        Assert.Empty(logger.Entries);
    }

    [Theory]
    [InlineData(AuthorizationStatus.Invalid, "invalid")]
    [InlineData(AuthorizationStatus.Deactivated, "deactivated")]
    public async Task A_queued_Challenge_under_an_Authorization_that_can_never_become_valid_fails_with_the_reason(
        AuthorizationStatus status,
        string wording)
    {
        string id = await QueueChallengeAsync(status);
        StubValidator validator = new();

        await Pool(validator).RunOnceAsync(TestContext.Current.CancellationToken);
        Challenge challenge = await ReadChallengeAsync(id);

        Assert.Empty(validator.Requests);
        Assert.Equal(ChallengeStatus.Invalid, challenge.Status);
        Assert.Equal("urn:ietf:params:acme:error:unauthorized", challenge.ErrorType);
        Assert.Equal($"The Authorization was {wording} before this Challenge was attempted.", challenge.ErrorDetail);
        Assert.Equal(status, challenge.Authorization.Status);
    }

    [Fact]
    public async Task An_Authorization_deactivated_while_its_Challenge_is_being_attempted_stays_deactivated_and_its_Order_invalid()
    {
        // The status is checked before the attempt and not after it; the Authorization's version is
        // what keeps a proof that arrives late from reviving it (RFC 8555 §7.5.2: deactivated is final).
        string id = await QueueChallengeAsync(AuthorizationStatus.Pending);
        await PlaceOrderAsync("order-1", "authorization-1");
        StubValidator validator = new()
        {
            OnValidate = () =>
            {
                using AcmeDbContext client = NewContext();
                client.Authorizations.Single(authorization => authorization.Id == "authorization-1").Deactivate();
                client.SaveChanges();
            },
        };

        await Pool(validator).RunOnceAsync(TestContext.Current.CancellationToken);
        Challenge challenge = await ReadChallengeAsync(id);
        await using AcmeDbContext reader = NewContext();
        Order order = await reader.Orders
            .Include(placed => placed.Authorizations)
            .SingleAsync(placed => placed.Id == "order-1", TestContext.Current.CancellationToken);

        Assert.Single(validator.Requests);
        Assert.Equal(AuthorizationStatus.Deactivated, challenge.Authorization.Status);
        Assert.NotEqual(ChallengeStatus.Valid, challenge.Status);
        Assert.Equal(OrderStatus.Invalid, order.StatusAt(_clock.GetUtcNow().UtcDateTime));
    }

    [Fact]
    public async Task When_another_node_settled_the_Challenge_first_that_outcome_stands_and_nothing_of_this_one_leaks()
    {
        // The other node fails the first Challenge while this node is succeeding at it. This
        // node's outcome — Challenge valid, Authorization valid — must be dropped whole: half of
        // it must not ride along with the save of the next Challenge in the batch.
        string first = await QueueChallengeAsync(AuthorizationStatus.Pending, "1");
        string second = await QueueChallengeAsync(AuthorizationStatus.Pending, "2");
        StubValidator validator = new()
        {
            OnValidate = () =>
            {
                using AcmeDbContext otherNode = NewContext();
                Challenge theirs = otherNode.Challenges.Single(challenge => challenge.Id == first);
                theirs.Fail(new ChallengeError("urn:ietf:params:acme:error:connection", "the other node could not reach it"));
                otherNode.SaveChanges();
            },
        };

        await Pool(validator).RunOnceAsync(TestContext.Current.CancellationToken);
        Challenge lost = await ReadChallengeAsync(first);
        Challenge won = await ReadChallengeAsync(second);

        Assert.Equal(ChallengeStatus.Invalid, lost.Status);
        Assert.Equal("the other node could not reach it", lost.ErrorDetail);
        Assert.Equal(AuthorizationStatus.Pending, lost.Authorization.Status);
        Assert.Equal(ChallengeStatus.Valid, won.Status);
        Assert.Equal(AuthorizationStatus.Valid, won.Authorization.Status);
    }

    [Fact]
    public async Task A_stop_request_during_an_attempt_stops_the_engine_rather_than_failing_the_Challenge()
    {
        string id = await QueueChallengeAsync(AuthorizationStatus.Pending);
        using CancellationTokenSource cancellation = new();
        StubValidator validator = new() { OnValidate = cancellation.Cancel, Failure = new OperationCanceledException(cancellation.Token) };

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Pool(validator).RunOnceAsync(cancellation.Token));
        Challenge challenge = await ReadChallengeAsync(id);

        Assert.Equal(ChallengeStatus.Processing, challenge.Status);
        Assert.Null(challenge.ErrorType);
    }

    [Fact]
    public async Task Does_not_start_an_attempt_once_stopping()
    {
        await QueueChallengeAsync(AuthorizationStatus.Pending);
        using CancellationTokenSource cancellation = new();
        await cancellation.CancelAsync();
        StubValidator validator = new();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Pool(validator).RunOnceAsync(cancellation.Token));

        Assert.Empty(validator.Requests);
    }

    [Fact]
    public async Task A_retry_schedule_that_cannot_be_read_is_logged_loudly_and_nothing_is_attempted_rather_than_retrying_nothing()
    {
        // The options pipeline refuses this at startup and on reload; if it ever got through, a
        // silent "no retries" would be the worst way to find out.
        string id = await QueueChallengeAsync(AuthorizationStatus.Pending);
        StubValidator validator = new();
        RecordingLogger<ValidationPool> logger = new();

        await Pool(validator, ["soon"], logger: logger).RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Empty(validator.Requests);
        Assert.Equal(ChallengeStatus.Processing, (await ReadChallengeAsync(id)).Status);
        (LogLevel level, string message) = Assert.Single(logger.Entries);
        Assert.Equal(LogLevel.Error, level);
        Assert.Equal("Reading the Validation queue failed; it is read again at the next look.", message);
        Assert.Equal(
            "Acme:Validation:RetryDelays: 'soon' is not a non-negative hh:mm:ss delay.",
            Assert.IsType<InvalidOperationException>(Assert.Single(logger.Exceptions)).Message);
        Assert.Equal(_clock.GetUtcNow(), _monitor.QueueUnreadableSince);
        Assert.Equal("Acme:Validation:RetryDelays: 'soon' is not a non-negative hh:mm:ss delay.", _monitor.LastQueueFailure);

        await Pool(validator).RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Null(_monitor.QueueUnreadableSince);
        Assert.Null(_monitor.LastQueueFailure);
    }

    [Fact]
    public async Task A_deployment_that_sets_no_retry_schedule_has_a_failed_attempt_retried_on_the_default_one()
    {
        // ADR 0118: the default schedule is applied where the setting is read, not held in the
        // options, so a missing key must still mean two retries, the first after five seconds,
        // rather than none.
        string id = await QueueChallengeAsync(AuthorizationStatus.Pending);
        StubValidator validator = new() { Failure = new InvalidOperationException("the host answered 404") };

        await Pool(validator, defaultSchedule: true).RunOnceAsync(TestContext.Current.CancellationToken);

        Challenge challenge = await ReadChallengeAsync(id);
        Assert.Equal(AuthorizationStatus.Pending, challenge.Authorization.Status);
        Assert.Equal(1, challenge.FailedAttempts);
        Assert.Equal(_clock.GetUtcNow().UtcDateTime.AddSeconds(5), challenge.NextAttemptAtUtc);
        Assert.Empty(_audit.Written);
    }

    [Fact]
    public async Task Only_the_terminal_failure_of_an_Authorization_is_an_Audit_Event_never_an_attempt()
    {
        // ADR 0009: per-attempt failures are dominated by client misconfiguration and would bury
        // everything that matters. The attempts are in the Diagnostic Log, correlated.
        string id = await QueueChallengeAsync(AuthorizationStatus.Pending);
        StubValidator validator = new() { Failure = new InvalidOperationException("the host answered 404") };

        await Pool(validator, retryDelays: ["00:00:10"]).RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Empty(_audit.Written);
        Assert.Empty(_failures.Counted);

        _clock.Advance(TimeSpan.FromSeconds(10));
        using (_correlation.Begin("the caller's"))
        {
            await Pool(validator, retryDelays: ["00:00:10"]).RunOnceAsync(TestContext.Current.CancellationToken);
        }

        Challenge challenge = await ReadChallengeAsync(id);
        AuditEvent auditEvent = Assert.Single(_audit.Written);
        Assert.Equal(AuthorizationStatus.Invalid, challenge.Authorization.Status);
        Assert.Equal(("account-1", new Identifier(IdentifierType.Dns, "host1.example.test")), Assert.Single(_failures.Counted));
        Assert.Equal(AuditEvents.AuthorizationFailed.Id, auditEvent.Id);
        // Each attempt is a work item of its own, with a correlation identifier of its own.
        Assert.Matches("^[0-9a-f]{16}$", auditEvent.Field(AuditFieldNames.CorrelationId));
        Assert.Equal(TestHashes.Base64Url("thumbprint-1"), auditEvent.Field(AuditFieldNames.AccountThumbprint));
        Assert.Equal("account-1", auditEvent.Field(AuditFieldNames.AccountId));
        Assert.Equal("authorization-1", auditEvent.Field(AuditFieldNames.AuthorizationId));
        Assert.Equal("dns:host1.example.test", auditEvent.Field(AuditFieldNames.Identifier));
        Assert.Equal("http-01", auditEvent.Field(AuditFieldNames.ChallengeType));
        Assert.Equal("urn:ietf:params:acme:error:serverInternal", auditEvent.Field(AuditFieldNames.ErrorType));
        Assert.Equal("The ACME Server failed while attempting this Challenge. Its Diagnostic Log has the details.", auditEvent.Field(AuditFieldNames.ErrorDetail));
    }

    /// <summary>A pending Order of the Account holding the given Authorizations, which must exist.</summary>
    private async Task PlaceOrderAsync(string orderId, params string[] authorizationIds)
    {
        await using AcmeDbContext context = NewContext();
        DateTime now = _clock.GetUtcNow().UtcDateTime;
        Order order = new()
        {
            Id = orderId,
            AccountId = "account-1",
            IdentifierSetHash = TestHashes.LowercaseHex("hash"),
            CreatedAtUtc = now,
            ExpiresAtUtc = now + Order.Lifetime,
        };
        order.Authorizations.AddRange(context.Authorizations.Where(authorization => authorizationIds.Contains(authorization.Id)));
        context.Orders.Add(order);
        await context.SaveChangesAsync(TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task Says_at_Information_that_a_Challenge_proved_control_and_that_the_Order_it_completed_is_ready_but_not_one_still_waiting()
    {
        await QueueChallengeAsync(AuthorizationStatus.Pending, "1");
        await QueueChallengeAsync(AuthorizationStatus.Pending, "2");
        await PlaceOrderAsync("order-both", "authorization-1", "authorization-2");
        await PlaceOrderAsync("order-first", "authorization-1");
        RecordingLogger<ValidationPool> logger = new();

        await Pool(new StubValidator(), logger: logger).RunOnceAsync(TestContext.Current.CancellationToken);

        (LogLevel, string)[] expected =
            [
                (LogLevel.Information, "Challenge challenge-1 (http-01) proved control of host1.example.test for Account account-1; its Authorization is valid."),
                (LogLevel.Information, "Order order-first of Account account-1 for host1.example.test is ready: every Authorization is valid, and it can be finalized."),
                (LogLevel.Information, "Challenge challenge-2 (http-01) proved control of host2.example.test for Account account-1; its Authorization is valid."),
                (LogLevel.Information, "Order order-both of Account account-1 for host1.example.test, host2.example.test is ready: every Authorization is valid, and it can be finalized."),
            ];

        Assert.Equal(expected.Order(), logger.Entries.Order());
    }

    [Fact]
    public async Task Says_at_Information_that_an_Authorization_failed_for_good_and_why()
    {
        await QueueChallengeAsync(AuthorizationStatus.Pending);
        RecordingLogger<ValidationPool> logger = new();
        StubValidator validator = new() { Failure = new InvalidOperationException("the host answered 404") };

        await Pool(validator, retryDelays: [], logger: logger).RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Contains(
            (LogLevel.Information,
                "Challenge challenge-1 (http-01) did not prove control of host1.example.test for Account account-1; its Authorization is invalid. " +
                "urn:ietf:params:acme:error:serverInternal: The ACME Server failed while attempting this Challenge. Its Diagnostic Log has the details."),
            logger.Entries);
        Assert.Contains((LogLevel.Error, "Validating Challenge challenge-1 failed unexpectedly."), logger.Entries);
    }

    [Fact]
    public async Task A_validator_that_throws_is_a_defect_reported_as_Admin_Event_6590_with_the_attempt_s_correlation()
    {
        await QueueChallengeAsync(AuthorizationStatus.Pending);
        StubValidator validator = new() { Failure = new InvalidOperationException("the validator broke") };

        await Pool(validator, retryDelays: []).RunOnceAsync(TestContext.Current.CancellationToken);

        AdminEvent reported = Assert.Single(_admin.Of(AdminEvents.UnhandledExceptionsThrown));
        Assert.Equal("System.InvalidOperationException", reported.Field(AdminFieldNames.ExceptionType));
        Assert.Equal("validation", reported.Field(AdminFieldNames.Operation));
        Assert.Equal("1", reported.Field(AdminFieldNames.Occurrences));
        Assert.NotEqual(CorrelationContext.None, reported.Field(AdminFieldNames.CorrelationId));
    }

    [Theory]
    [InlineData(-2, 0)]
    [InlineData(1205, 0)]
    [InlineData(1222, 0)]
    [InlineData(53, 0)]
    [InlineData(547, 1)]
    public async Task An_attempt_whose_database_cannot_be_reached_or_is_busy_is_logged_but_is_no_Admin_Event_6590(int number, int reported)
    {
        // An outage is Admin Event 6201, written by the capacity monitor, and a busy database that
        // stays busy is 6206; a database that answered with an error of its own is still a defect.
        await QueueChallengeAsync(AuthorizationStatus.Pending);
        RecordingLogger<ValidationPool> logger = new();
        int contexts = 0;

        // The first context reads the queue, the second is the attempt's own.
        await Pool(new StubValidator(), logger: logger, onContext: () =>
        {
            if (Interlocked.Increment(ref contexts) is 2)
            {
                throw new InvalidOperationException("the attempt's store failed", SqlFailures.WithNumber(number));
            }
        }).RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Contains("Attempting Challenge challenge-1 failed; the other attempts went on.", logger.Messages);
        Assert.Equal(reported, _admin.Of(AdminEvents.UnhandledExceptionsThrown).Count);
    }

    [Theory]
    [InlineData(-2, 0)]
    [InlineData(1205, 0)]
    [InlineData(10061, 0)]
    [InlineData(547, 1)]
    public async Task A_validator_whose_database_cannot_be_reached_or_is_busy_is_logged_but_is_no_Admin_Event_6590(int number, int reported)
    {
        await QueueChallengeAsync(AuthorizationStatus.Pending);
        RecordingLogger<ValidationPool> logger = new();
        StubValidator validator = new() { Failure = new AggregateException(SqlFailures.WithNumber(number)) };

        await Pool(validator, retryDelays: [], logger: logger).RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Contains((LogLevel.Error, "Validating Challenge challenge-1 failed unexpectedly."), logger.Entries);
        Assert.Equal(reported, _admin.Of(AdminEvents.UnhandledExceptionsThrown).Count);
    }

    [Fact]
    public async Task Writes_what_was_thrown_to_the_Diagnostic_Log_with_the_failure_for_good()
    {
        // The Challenge's error has fixed words; what the platform said is for the administrator (ADR 0086).
        await QueueChallengeAsync(AuthorizationStatus.Pending);
        RecordingLogger<ValidationPool> logger = new();
        HttpRequestException cause = new("No connection could be made to 198.51.100.99.");
        StubValidator validator = new()
        {
            Outcome = ChallengeValidationOutcome.Failure("urn:ietf:params:acme:error:connection", "Fetching failed: the connection failed.", cause),
        };

        await Pool(validator, retryDelays: [], logger: logger).RunOnceAsync(TestContext.Current.CancellationToken);

        int line = logger.Entries.FindIndex(entry => entry.Message.Contains("did not prove control", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Information, logger.Entries[line].Level);
        Assert.EndsWith("urn:ietf:params:acme:error:connection: Fetching failed: the connection failed.", logger.Entries[line].Message, StringComparison.Ordinal);
        Assert.Same(cause, logger.Exceptions[line]);
    }

    [Fact]
    public async Task Says_only_that_another_node_settled_the_Challenge_first_and_nothing_of_this_node_s_outcome()
    {
        string id = await QueueChallengeAsync(AuthorizationStatus.Pending);
        RecordingLogger<ValidationPool> logger = new();
        StubValidator validator = new()
        {
            OnValidate = () =>
            {
                using AcmeDbContext otherNode = NewContext();
                otherNode.Challenges.Single(challenge => challenge.Id == id)
                    .Fail(new ChallengeError("urn:ietf:params:acme:error:connection", "the other node could not reach it"));
                otherNode.SaveChanges();
            },
        };

        await Pool(validator, logger: logger).RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Equal(
            [(LogLevel.Information, "Challenge challenge-1 was changed by another node while it was being attempted here; that outcome stands.")],
            logger.Entries);
    }

    [Fact]
    public async Task Writes_no_Audit_Event_for_an_Authorization_this_node_failed_when_another_node_settled_the_Challenge_first()
    {
        string id = await QueueChallengeAsync(AuthorizationStatus.Pending);
        StubValidator validator = new()
        {
            Failure = new InvalidOperationException("the host answered 404"),
            OnValidate = () =>
            {
                using AcmeDbContext otherNode = NewContext();
                otherNode.Challenges.Single(challenge => challenge.Id == id)
                    .Fail(new ChallengeError("urn:ietf:params:acme:error:connection", "the other node could not reach it"));
                otherNode.SaveChanges();
            },
        };

        await Pool(validator, retryDelays: []).RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Empty(_audit.Written);
    }

    [Fact]
    public async Task Does_not_ask_which_Orders_a_Challenge_made_ready_where_the_Diagnostic_Log_is_not_listening_at_Information()
    {
        await QueueChallengeAsync(AuthorizationStatus.Pending);
        await PlaceOrderAsync("order-1", "authorization-1");
        RecordingLogger<ValidationPool> logger = new(enabled: false);

        await Pool(new StubValidator(), logger: logger).RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Empty(logger.Entries);
        Assert.Equal(ChallengeStatus.Valid, (await ReadChallengeAsync("challenge-1")).Status);
        Assert.False(QueriedOrders());
    }

    /// <summary>Whether an attempt read the Orders table, quoted as SQLite or SQL Server quotes it.</summary>
    private bool QueriedOrders() =>
        _turns.Commands.Any(command => command.Contains("\"Orders\"", StringComparison.Ordinal) || command.Contains("[Orders]", StringComparison.Ordinal));

    [Fact]
    public async Task Asks_which_Orders_a_Challenge_made_ready_where_the_Diagnostic_Log_is_listening_at_Information()
    {
        // The other side of the test above: the query it looks for is the one that is made here.
        await QueueChallengeAsync(AuthorizationStatus.Pending);
        await PlaceOrderAsync("order-1", "authorization-1");

        await Pool(new StubValidator(), logger: new RecordingLogger<ValidationPool>()).RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.True(QueriedOrders());
    }

    [Fact]
    public async Task Says_nothing_at_Information_of_an_attempt_that_failed_and_will_be_retried()
    {
        // Attempts that will be retried say nothing; only a proof or a failure for good does.
        string id = await QueueChallengeAsync(AuthorizationStatus.Pending);
        RecordingLogger<ValidationPool> logger = new();
        StubValidator validator = new() { Outcome = ChallengeValidationOutcome.Failure("urn:ietf:params:acme:error:connection", "no answer") };

        await Pool(validator, retryDelays: ["00:00:10"], logger: logger).RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Equal(ChallengeStatus.Processing, (await ReadChallengeAsync(id)).Status);
        Assert.Empty(logger.Entries);
        Assert.Empty(_audit.Written);
    }

    [Theory]
    [InlineData(AuthorizationStatus.Invalid)]
    [InlineData(AuthorizationStatus.Deactivated)]
    public async Task Neither_audits_nor_logs_as_a_failure_for_good_an_Authorization_that_had_already_ended(AuthorizationStatus status)
    {
        // The Authorization's own end was audited when it happened; the Challenge left behind under
        // it is only taken out of the queue, and is no Authorization failing a second time.
        string id = await QueueChallengeAsync(status);
        RecordingLogger<ValidationPool> logger = new();

        await Pool(new StubValidator(), logger: logger).RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Equal(ChallengeStatus.Invalid, (await ReadChallengeAsync(id)).Status);
        Assert.Empty(_audit.Written);
        Assert.Empty(logger.Entries);
    }

    [Fact]
    public async Task A_stop_request_during_an_attempt_is_no_failure_in_the_Diagnostic_Log()
    {
        await QueueChallengeAsync(AuthorizationStatus.Pending);
        using CancellationTokenSource cancellation = new();
        RecordingLogger<ValidationPool> logger = new();
        StubValidator validator = new() { OnValidate = cancellation.Cancel, Failure = new OperationCanceledException(cancellation.Token) };

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Pool(validator, logger: logger).RunOnceAsync(cancellation.Token));

        Assert.Empty(logger.Entries);
    }

    [Fact]
    public async Task A_stop_request_ends_the_engine_only_once_the_attempt_that_runs_has_ended()
    {
        // The attempt goes on past the stop request, as one between its probe and its save does;
        // the engine waits for it rather than leaving it behind.
        await QueueChallengeAsync(AuthorizationStatus.Pending);
        using SemaphoreSlim entered = new(0);
        using ManualResetEventSlim release = new();
        StubValidator validator = new()
        {
            OnValidate = () =>
            {
                entered.Release();
                release.Wait(TimeSpan.FromSeconds(30));
            },
        };
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);

        Task loop = Pool(validator).RunAsync(TimeSpan.FromMinutes(5), stop.Token);
        Assert.True(await entered.WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken));
        await stop.CancelAsync();
        await Task.Delay(200, TestContext.Current.CancellationToken);

        Assert.False(loop.IsCompleted);

        release.Set();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Bounded(loop));
    }

    private static async Task UntilAsync(Func<bool> condition)
    {
        using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(30));

        while (!condition())
        {
            await Task.Delay(10, timeout.Token);
        }
    }

    /// <summary>
    /// The end of a run of the engine, waited for no longer than the other waits here: a run that
    /// does not end fails its test with a <see cref="TimeoutException"/> instead of hanging the
    /// suite. Once in about 350 runs of the suite beside fifteen more copies of it, one did not end
    /// after its stop request (#1548).
    /// </summary>
    private static Task Bounded(Task run) => run.WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);

    [Fact]
    public async Task A_Challenge_whose_Validation_Target_does_not_answer_holds_up_no_other_Challenge()
    {
        string slow = await QueueChallengeAsync(AuthorizationStatus.Pending, "1", TimeSpan.FromMinutes(2));
        string quick = await QueueChallengeAsync(AuthorizationStatus.Pending, "2", TimeSpan.FromMinutes(1));
        GatedValidator validator = new("token-1");

        Task cycle = Pool(validator, concurrency: 2).RunOnceAsync(TestContext.Current.CancellationToken);
        await UntilAsync(() => _audit.Written.Count is 1);

        // The second Challenge is attempted, saved and audited while the first still waits. The
        // audit record says only that the second is done: the first may not have reached its
        // validator yet, and until it has, its attempt is still reading the database, which the
        // test's own reads below must not share the connection with. Once it has entered the gate,
        // nothing touches the database until the first is let go.
        await validator.EnteredAsync("token-1");
        Challenge settled = await ReadChallengeAsync(quick);
        Assert.False(cycle.IsCompleted);
        Assert.Equal(ChallengeStatus.Invalid, settled.Status);
        Assert.Equal(ChallengeStatus.Processing, (await ReadChallengeAsync(slow)).Status);

        validator.Release("token-1");
        await Bounded(cycle);

        Assert.Equal(ChallengeStatus.Invalid, (await ReadChallengeAsync(slow)).Status);
        Assert.Equal(2, _audit.Written.Count);
    }

    [Fact]
    public async Task Attempts_no_more_Challenges_at_once_than_the_setting_allows()
    {
        foreach (int number in Enumerable.Range(1, 4))
        {
            await QueueChallengeAsync(AuthorizationStatus.Pending, number.ToString(System.Globalization.CultureInfo.InvariantCulture), TimeSpan.FromMinutes(10 - number));
        }

        GatedValidator validator = new("token-1", "token-2", "token-3", "token-4");

        Task cycle = Pool(validator, concurrency: 2).RunOnceAsync(TestContext.Current.CancellationToken);
        await validator.EnteredAsync("token-1");
        await validator.EnteredAsync("token-2");
        await Task.Delay(200, TestContext.Current.CancellationToken);

        Assert.Equal(["token-1", "token-2"], validator.Entered.Order());

        // Each Challenge is let go only after the previous attempt has saved, so that the attempts
        // never write at the same moment; a slot freed by one is taken by the next in the queue.
        validator.Release("token-1");
        await validator.EnteredAsync("token-3");
        validator.Release("token-2");
        await validator.EnteredAsync("token-4");
        validator.Release("token-3");
        await UntilAsync(() => _audit.Written.Count is 3);
        validator.Release("token-4");
        await Bounded(cycle);

        Assert.Equal(4, _audit.Written.Count);
        Assert.Equal(2, validator.MostAtOnce);
    }

    [Fact]
    public async Task With_a_single_attempt_at_a_time_the_Challenges_are_attempted_oldest_due_first()
    {
        await QueueChallengeAsync(AuthorizationStatus.Pending, "3", TimeSpan.FromMinutes(1));
        await QueueChallengeAsync(AuthorizationStatus.Pending, "2", TimeSpan.FromMinutes(2));
        await QueueChallengeAsync(AuthorizationStatus.Pending, "1", TimeSpan.FromMinutes(3));
        StubValidator validator = new();

        await Pool(validator, concurrency: 1).RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Equal(["token-1", "token-2", "token-3"], validator.Requests.Select(request => request.Token));
    }

    /// <summary>
    /// Processing Challenges of an Account, all due, the first of them the most overdue: by an hour
    /// unless <paramref name="overdue"/> says otherwise, numbered from <paramref name="first"/>.
    /// Synchronous, so that a validator can queue them while an attempt is under way.
    /// </summary>
    private void QueueBacklog(string accountId, int count, TimeSpan? overdue = null, int first = 1)
    {
        using AcmeDbContext context = NewContext();
        DateTime now = _clock.GetUtcNow().UtcDateTime;

        if (context.Accounts.Find(accountId) is null)
        {
            context.Accounts.Add(new Account { Id = accountId, Thumbprint = TestHashes.Base64Url("thumbprint-" + accountId), PublicKey = "{}", CreatedAtUtc = now, LastSeenAtUtc = now });
        }

        for (int number = first; number < first + count; number++)
        {
            string suffix = $"{accountId}-{number}";
            context.Authorizations.Add(new Authorization
            {
                CreatedAtUtc = now,
                Id = "authorization-" + suffix,
                AccountId = accountId,
                IdentifierType = IdentifierType.Dns,
                IdentifierValue = $"host{suffix}.example.test",
                ExpiresAtUtc = now + Authorization.PendingLifetime,
            });
            context.Challenges.Add(new Challenge
            {
                CreatedAtUtc = now,
                Id = "challenge-" + suffix,
                AuthorizationId = "authorization-" + suffix,
                Type = Http01ChallengeValidator.ChallengeType,
                Token = "token-" + suffix,
                Status = ChallengeStatus.Processing,
                NextAttemptAtUtc = now - (overdue ?? TimeSpan.FromHours(1)) + TimeSpan.FromSeconds(number),
            });
        }

        context.SaveChanges();
    }

    [Fact]
    public async Task An_Account_alone_in_the_queue_has_every_one_of_its_Challenges_attempted_oldest_due_first()
    {
        QueueBacklog("account-a", 30);
        StubValidator validator = new();

        await Pool(validator, concurrency: 1).RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Equal(
            Enumerable.Range(1, 30).Select(number => $"token-account-a-{number}"),
            validator.Requests.Select(request => request.Token));
    }

    [Fact]
    public async Task A_newcomer_among_more_Accounts_with_a_backlog_than_there_are_workers_is_attempted_within_one_turn_of_them()
    {
        // Five Accounts with a backlog of ten each, all older than anything the newcomer has, and
        // one worker. The newcomer answers while the third of them is being attempted. Taken
        // oldest first, it would wait behind all fifty; taken in turns, it waits for the two
        // Accounts not yet served, and goes before every Account's second Challenge.
        string[] backlogged = ["account-a", "account-b", "account-c", "account-d", "account-e"];

        foreach (string accountId in backlogged)
        {
            QueueBacklog(accountId, 10);
        }

        StubValidator validator = new()
        {
            OnRequest = request =>
            {
                if (request.Token == "token-account-c-1")
                {
                    QueueBacklog("account-n", 1, overdue: TimeSpan.FromSeconds(1));
                }
            },
        };

        await Pool(validator, concurrency: 1).RunOnceAsync(TestContext.Current.CancellationToken);

        string[] tokens = [.. validator.Requests.Select(request => request.Token)];
        Assert.Equal(51, tokens.Length);
        Assert.Equal(
            [
                "token-account-a-1", "token-account-b-1", "token-account-c-1", "token-account-d-1", "token-account-e-1",
                "token-account-n-1",
                "token-account-a-2", "token-account-b-2", "token-account-c-2", "token-account-d-2", "token-account-e-2",
            ],
            tokens[..11]);
    }

    [Fact]
    public async Task One_Account_s_backlog_holds_no_more_workers_than_its_share_however_many_are_free()
    {
        QueueBacklog("account-a", 6);
        StallingValidator validator = new(_clock, [.. Enumerable.Range(1, 6).Select(number => $"token-account-a-{number}")]);

        Task run = Pool(validator, concurrency: 5, perAccount: 2).RunOnceAsync(TestContext.Current.CancellationToken);

        // Two at a time, each pair held until the deadline ends it: the other three workers stay
        // idle rather than going to the same Account.
        for (int pair = 0; pair < 3; pair++)
        {
            await UntilAsync(() => validator.Entered.Count == 2 * (pair + 1));
            await Task.Delay(200, TestContext.Current.CancellationToken);
            Assert.Equal(2 * (pair + 1), validator.Entered.Count);
            _clock.Advance(StallingValidator.Deadline);
        }

        await Bounded(run);

        Assert.Equal(2, validator.MostAtOnce);
        Assert.Equal(6, _audit.Written.Count);
    }

    [Fact]
    public async Task A_worker_one_Account_may_not_hold_goes_to_another_Account()
    {
        QueueBacklog("account-a", 3);
        QueueBacklog("account-b", 1, overdue: TimeSpan.FromMinutes(1));
        StallingValidator validator = new(_clock, "token-account-a-1", "token-account-a-2", "token-account-a-3", "token-account-b-1");

        Task run = Pool(validator, concurrency: 3, perAccount: 1).RunOnceAsync(TestContext.Current.CancellationToken);
        await UntilAsync(() => validator.Entered.Count == 2);
        await Task.Delay(200, TestContext.Current.CancellationToken);

        Assert.Equal(["token-account-a-1", "token-account-b-1"], validator.Entered.Keys.Order());

        _clock.Advance(StallingValidator.Deadline);
        await UntilAsync(() => validator.Entered.Count == 3);
        _clock.Advance(StallingValidator.Deadline);
        await UntilAsync(() => validator.Entered.Count == 4);
        _clock.Advance(StallingValidator.Deadline);
        await Bounded(run);

        Assert.Equal(1, validator.MostAtOnceFor("account-a"));
    }

    [Fact]
    public async Task A_Validation_Target_that_holds_every_worker_to_the_deadline_delays_another_Account_s_first_attempt_by_one_free_worker_and_no_more()
    {
        // Account A's four Validation Targets never answer; each attempt lasts until the transport
        // deadline. A has been waiting longest, and holds both workers when B answers. B's first
        // attempt starts on the first worker that frees, ahead of A's third and fourth Challenge,
        // not after a batch: one deadline after the answer, where waiting behind A's backlog
        // would have cost two.
        QueueBacklog("account-a", 4);
        StallingValidator validator = new(_clock, "token-account-a-1", "token-account-a-2", "token-account-a-3", "token-account-a-4", "token-account-b-1");
        DateTimeOffset answered = _clock.GetUtcNow();
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);

        Task loop = Pool(validator, concurrency: 2, perAccount: 2).RunAsync(TimeSpan.FromMinutes(5), stop.Token);
        await UntilAsync(() => validator.Entered.Count == 2);
        QueueBacklog("account-b", 1, overdue: TimeSpan.FromSeconds(1));
        _wake.Wake();
        await Task.Delay(200, TestContext.Current.CancellationToken);

        Assert.False(validator.Entered.ContainsKey("token-account-b-1"));

        _clock.Advance(StallingValidator.Deadline);
        await UntilAsync(() => validator.Entered.ContainsKey("token-account-b-1") && validator.Entered.ContainsKey("token-account-a-3"));

        Assert.Equal(answered + StallingValidator.Deadline, validator.Entered["token-account-b-1"]);
        Assert.False(validator.Entered.ContainsKey("token-account-a-4"));

        _clock.Advance(StallingValidator.Deadline);
        await UntilAsync(() => validator.Entered.ContainsKey("token-account-a-4"));
        Assert.Equal(answered + (2 * StallingValidator.Deadline), validator.Entered["token-account-a-4"]);

        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Bounded(loop));
    }

    [Fact]
    public async Task A_Validation_Target_that_holds_its_attempt_to_the_deadline_does_not_delay_another_Account_s_first_attempt_while_a_worker_is_free()
    {
        QueueBacklog("account-a", 1);
        StallingValidator validator = new(_clock, "token-account-a-1");
        DateTimeOffset answered = _clock.GetUtcNow();
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);

        Task loop = Pool(validator, concurrency: 2).RunAsync(TimeSpan.FromMinutes(5), stop.Token);
        await UntilAsync(() => validator.Entered.Count == 1);
        QueueBacklog("account-b", 1, overdue: TimeSpan.FromSeconds(1));
        _wake.Wake();
        await UntilAsync(() => _audit.Written.Count == 1);

        // B's Challenge has been attempted, and its Authorization failed for good, before the clock
        // moved at all; A's attempt is still waiting for its deadline.
        Assert.Equal(answered, validator.Entered["token-account-b-1"]);
        Assert.Equal("authorization-account-b-1", _audit.Written.Single().Field(AuditFieldNames.AuthorizationId));

        _clock.Advance(StallingValidator.Deadline);
        await UntilAsync(() => _audit.Written.Count == 2);
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Bounded(loop));
    }

    /// <summary>A validator that fails every attempt at once, and records when, on the engine's clock, each one reached it.</summary>
    private StubValidator FailingAndTimed(ConcurrentQueue<(string Token, DateTimeOffset At)> attempts) => new()
    {
        Outcome = ChallengeValidationOutcome.Failure("urn:ietf:params:acme:error:connection", "no answer"),
        OnRequest = request => attempts.Enqueue((request.Token, _clock.GetUtcNow())),
    };

    /// <summary>Waits until the Challenge has this many failed attempts saved, so that its next one is scheduled.</summary>
    private async Task UntilFailedAttemptsAsync(string id, int failedAttempts)
    {
        using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(30));

        while ((await ReadChallengeAsync(id)).FailedAttempts != failedAttempts)
        {
            await Task.Delay(10, timeout.Token);
        }
    }

    /// <summary>
    /// Waits until the Challenge's stored status is <paramref name="status"/>. The engine saves an
    /// attempt's outcome only after the validator has returned, so a test that has seen the
    /// validator called has not yet seen the outcome saved.
    /// </summary>
    private async Task UntilStatusAsync(string id, ChallengeStatus status)
    {
        using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(30));

        while ((await ReadChallengeAsync(id)).Status != status)
        {
            await Task.Delay(10, timeout.Token);
        }
    }

    [Fact]
    public async Task A_retry_starts_exactly_when_its_delay_ends_not_at_the_next_tick_of_the_interval()
    {
        string id = await QueueChallengeAsync(AuthorizationStatus.Pending);
        ConcurrentQueue<(string Token, DateTimeOffset At)> attempts = new();
        DateTimeOffset answered = _clock.GetUtcNow();
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);

        Task loop = Pool(FailingAndTimed(attempts), retryDelays: ["00:00:05", "00:00:15"]).RunAsync(TimeSpan.FromSeconds(30), stop.Token);
        await UntilFailedAttemptsAsync(id, 1);

        // A second short of the delay, nothing; at the delay, the retry.
        _clock.Advance(TimeSpan.FromSeconds(4));
        await Task.Delay(200, TestContext.Current.CancellationToken);
        Assert.Single(attempts);

        _clock.Advance(TimeSpan.FromSeconds(1));
        await UntilFailedAttemptsAsync(id, 2);
        _clock.Advance(TimeSpan.FromSeconds(14));
        await Task.Delay(200, TestContext.Current.CancellationToken);
        Assert.Equal(2, attempts.Count);

        _clock.Advance(TimeSpan.FromSeconds(1));
        await UntilAsync(() => _audit.Written.Count == 1);

        Assert.Equal([answered, answered.AddSeconds(5), answered.AddSeconds(20)], attempts.Select(attempt => attempt.At));
        Assert.Equal(AuthorizationStatus.Invalid, (await ReadChallengeAsync(id)).Authorization.Status);
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Bounded(loop));
    }

    [Fact]
    public async Task With_several_Challenges_waiting_the_loop_wakes_at_the_earliest_and_attempts_each_when_it_falls_due()
    {
        // Queued out of order, none due yet; the interval is far longer than any of the waits.
        await QueueChallengeAsync(AuthorizationStatus.Pending, "3", TimeSpan.FromSeconds(-12));
        await QueueChallengeAsync(AuthorizationStatus.Pending, "1", TimeSpan.FromSeconds(-5));
        await QueueChallengeAsync(AuthorizationStatus.Pending, "2", TimeSpan.FromSeconds(-8));
        ConcurrentQueue<(string Token, DateTimeOffset At)> attempts = new();
        DateTimeOffset start = _clock.GetUtcNow();
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);

        Task loop = Pool(FailingAndTimed(attempts)).RunAsync(TimeSpan.FromMinutes(5), stop.Token);

        _clock.Advance(TimeSpan.FromSeconds(5));
        await UntilAsync(() => _audit.Written.Count == 1);
        _clock.Advance(TimeSpan.FromSeconds(3));
        await UntilAsync(() => _audit.Written.Count == 2);
        _clock.Advance(TimeSpan.FromSeconds(4));
        await UntilAsync(() => _audit.Written.Count == 3);

        Assert.Equal(
            [("token-1", start.AddSeconds(5)), ("token-2", start.AddSeconds(8)), ("token-3", start.AddSeconds(12))],
            attempts.ToArray());
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Bounded(loop));
    }

    [Fact]
    public async Task A_retry_scheduled_while_the_loop_waits_for_a_later_one_brings_the_wake_forward()
    {
        // The loop waits for a Challenge due in a minute when a client answers another, whose
        // attempt fails with a retry due in five seconds.
        await QueueChallengeAsync(AuthorizationStatus.Pending, "1", TimeSpan.FromMinutes(-1));
        ConcurrentQueue<(string Token, DateTimeOffset At)> attempts = new();
        DateTimeOffset start = _clock.GetUtcNow();
        int contexts = 0;
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);

        Task loop = Pool(FailingAndTimed(attempts), retryDelays: ["00:00:05"], onContext: () => Interlocked.Increment(ref contexts))
            .RunAsync(TimeSpan.FromMinutes(5), stop.Token);
        await UntilAsync(() => Volatile.Read(ref contexts) == 1);

        string answered = await QueueChallengeAsync(AuthorizationStatus.Pending, "2");
        _wake.Wake();
        await UntilFailedAttemptsAsync(answered, 1);

        _clock.Advance(TimeSpan.FromSeconds(5));
        await UntilAsync(() => _audit.Written.Count == 1);
        _clock.Advance(TimeSpan.FromSeconds(55));
        await UntilAsync(() => attempts.Count == 3);

        Assert.Equal(
            [("token-2", start), ("token-2", start.AddSeconds(5)), ("token-1", start.AddMinutes(1))],
            attempts.ToArray());
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Bounded(loop));
    }

    [Fact]
    public async Task A_due_time_that_passes_while_the_loop_looks_is_attempted_at_once_and_spins_nothing()
    {
        // The Challenge falls due while the look that finds it waiting reads when: the timer it
        // sets has nothing left to wait for.
        string id = await QueueChallengeAsync(AuthorizationStatus.Pending, "1", TimeSpan.FromSeconds(-5));
        ConcurrentQueue<(string Token, DateTimeOffset At)> attempts = new();
        DateTimeOffset start = _clock.GetUtcNow();
        int contexts = 0;
        StatementsSeen statements = new(onNextDue: () => _clock.Advance(TimeSpan.FromSeconds(10)));
        StubValidator validator = new() { OnRequest = request => attempts.Enqueue((request.Token, _clock.GetUtcNow())) };
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);

        Task loop = Pool(validator, onContext: () => Interlocked.Increment(ref contexts), interceptor: statements)
            .RunAsync(TimeSpan.FromMinutes(5), stop.Token);
        await UntilAsync(() => !attempts.IsEmpty);
        await UntilStatusAsync(id, ChallengeStatus.Valid);
        await Task.Delay(500, TestContext.Current.CancellationToken);

        // The look that found it waiting, the look its timer started, the attempt, and the look the
        // attempt's end started; one claim, and nothing since.
        Assert.Equal([("token-1", start.AddSeconds(10))], attempts.ToArray());
        Assert.Equal(ChallengeStatus.Valid, (await ReadChallengeAsync(id)).Status);
        Assert.Equal(4, Volatile.Read(ref contexts));
        Assert.Equal(1, statements.Claims);
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Bounded(loop));
    }

    /// <summary>Whether a statement asks when the next Challenge falls due. The due Accounts are read with MIN as well, grouped by Account.</summary>
    private static bool AsksForNextDue(string commandText) =>
        commandText.Contains("MIN(", StringComparison.Ordinal) && !commandText.Contains("GROUP BY", StringComparison.Ordinal);

    /// <summary>How many times the engine's contexts have asked when the next Challenge falls due.</summary>
    private int NextDueQueries() => _turns.Commands.Count(AsksForNextDue);

    /// <summary>
    /// Counts the statements that claim a Challenge or give its claim back, and runs
    /// <paramref name="onNextDue"/> the first time the engine asks when the next Challenge falls due.
    /// While <see cref="FailingNextDue"/> is set, that question fails instead.
    /// </summary>
    private sealed class StatementsSeen(Action? onNextDue = null) : DbCommandInterceptor
    {
        private int _claims;
        private int _nextDue;

        public volatile bool FailingNextDue;

        public int Claims => Volatile.Read(ref _claims);

        public override ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default)
        {
            if (command.CommandText.Contains("ClaimedUntilUtc", StringComparison.Ordinal))
            {
                Interlocked.Increment(ref _claims);
            }

            return base.NonQueryExecutingAsync(command, eventData, result, cancellationToken);
        }

        public override ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default)
        {
            if (AsksForNextDue(command.CommandText))
            {
                if (FailingNextDue)
                {
                    throw new InvalidOperationException("the database went away");
                }

                if (Interlocked.Increment(ref _nextDue) is 1)
                {
                    onNextDue?.Invoke();
                }
            }

            return base.ReaderExecutingAsync(command, eventData, result, cancellationToken);
        }
    }

    [Fact]
    public async Task A_Challenge_another_node_scheduled_is_attempted_at_the_next_tick_of_the_interval()
    {
        // Nothing waits when the loop looks; then another node schedules a retry ten seconds out.
        // No wake reaches this node, and its timer was set before the row existed: the interval
        // is what finds it.
        ConcurrentQueue<DateTimeOffset> attempted = new();
        StubValidator timed = new() { OnRequest = _ => attempted.Enqueue(_clock.GetUtcNow()) };
        DateTimeOffset start = _clock.GetUtcNow();
        int contexts = 0;
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);

        Task loop = Pool(timed, onContext: () => Interlocked.Increment(ref contexts)).RunAsync(TimeSpan.FromSeconds(30), stop.Token);
        // The first look has asked when the next Challenge falls due, and found none.
        await UntilAsync(() => Volatile.Read(ref contexts) == 1 && NextDueQueries() == 1);
        await Task.Delay(200, TestContext.Current.CancellationToken);

        string id = await QueueChallengeAsync(AuthorizationStatus.Pending, "1", TimeSpan.FromSeconds(-10));
        _clock.Advance(TimeSpan.FromSeconds(10));
        await Task.Delay(200, TestContext.Current.CancellationToken);

        // Due now, but nothing on this node knows.
        Assert.Empty(attempted);

        _clock.Advance(TimeSpan.FromSeconds(20));
        await UntilAsync(() => !attempted.IsEmpty);
        await UntilStatusAsync(id, ChallengeStatus.Valid);

        Assert.Equal([start.AddSeconds(30)], attempted.ToArray());
        Assert.Equal(ChallengeStatus.Valid, (await ReadChallengeAsync(id)).Status);
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Bounded(loop));
    }

    [Fact]
    public async Task A_retry_falls_due_on_time_while_another_attempt_holds_a_worker()
    {
        // B's Validation Target does not answer, and holds one worker until its deadline; A fails
        // at once. The look A's end starts has a worker free, and sets the timer for A's retry.
        await QueueChallengeAsync(AuthorizationStatus.Pending, "1", TimeSpan.FromMinutes(2));
        string a = await QueueChallengeAsync(AuthorizationStatus.Pending, "2", TimeSpan.FromMinutes(1));
        StallingValidator validator = new(_clock, "token-1");
        DateTimeOffset start = _clock.GetUtcNow();
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);

        Task loop = Pool(validator, retryDelays: ["00:00:05"], concurrency: 2).RunAsync(TimeSpan.FromMinutes(5), stop.Token);
        await UntilAsync(() => validator.Entered.ContainsKey("token-1"));
        await UntilFailedAttemptsAsync(a, 1);

        _clock.Advance(TimeSpan.FromSeconds(5));
        await UntilAsync(() => _audit.Written.Count == 1);

        Assert.Equal(start.AddSeconds(5), validator.Entered["token-2"]);
        Assert.Equal(start, validator.Entered["token-1"]);
        // B is still waiting for its deadline, which is 30 seconds out.
        Assert.Equal(2, validator.MostAtOnce);
        Assert.Equal(0, (await ReadChallengeAsync("challenge-1")).FailedAttempts);
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Bounded(loop));
    }

    [Fact]
    public async Task A_Challenge_another_node_settled_before_it_fell_due_rings_no_timer_once_a_look_has_found_it_gone()
    {
        // The loop sets its timer for a Challenge due in a minute. Another node settles it, and a
        // later look finds nothing waiting: the timer is stopped, and the minute passes without a look.
        await QueueChallengeAsync(AuthorizationStatus.Pending, "1", TimeSpan.FromMinutes(-1));
        int contexts = 0;
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);

        Task loop = Pool(new StubValidator(), onContext: () => Interlocked.Increment(ref contexts)).RunAsync(TimeSpan.FromMinutes(5), stop.Token);
        await UntilAsync(() => NextDueQueries() == 1);

        await using (AcmeDbContext otherNode = NewContext())
        {
            Challenge settled = await otherNode.Challenges.SingleAsync(challenge => challenge.Id == "challenge-1", TestContext.Current.CancellationToken);
            settled.Status = ChallengeStatus.Invalid;
            await otherNode.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        _wake.Wake();
        await UntilAsync(() => NextDueQueries() == 2);
        await Task.Delay(200, TestContext.Current.CancellationToken);
        Assert.Equal(2, Volatile.Read(ref contexts));

        _clock.Advance(TimeSpan.FromMinutes(1));
        await Task.Delay(200, TestContext.Current.CancellationToken);

        Assert.Equal(2, Volatile.Read(ref contexts));
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Bounded(loop));
    }

    [Fact]
    public async Task A_due_time_between_two_milliseconds_rings_the_timer_once_at_the_later_one()
    {
        // The timer counts whole milliseconds. Set for the earlier one, it would ring before the
        // Challenge is due, and the look it starts would find half a millisecond left, ring at
        // once, and again, for as long as the clock stood still.
        string id = await QueueChallengeAsync(AuthorizationStatus.Pending, "1", -TimeSpan.FromTicks(TimeSpan.TicksPerSecond * 5 + (TimeSpan.TicksPerMillisecond / 2)));
        ConcurrentQueue<(string Token, DateTimeOffset At)> attempts = new();
        StubValidator validator = new() { OnRequest = request => attempts.Enqueue((request.Token, _clock.GetUtcNow())) };
        DateTimeOffset start = _clock.GetUtcNow();
        int contexts = 0;
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);

        Task loop = Pool(validator, onContext: () => Interlocked.Increment(ref contexts)).RunAsync(TimeSpan.FromMinutes(5), stop.Token);
        await UntilAsync(() => NextDueQueries() == 1);

        _clock.Advance(TimeSpan.FromSeconds(5));
        await Task.Delay(200, TestContext.Current.CancellationToken);

        Assert.Empty(attempts);
        Assert.Equal(1, Volatile.Read(ref contexts));

        _clock.Advance(TimeSpan.FromMilliseconds(1));
        await UntilAsync(() => !attempts.IsEmpty);
        await UntilStatusAsync(id, ChallengeStatus.Valid);

        Assert.Equal([("token-1", start.AddMilliseconds(5001))], attempts.ToArray());
        Assert.Equal(ChallengeStatus.Valid, (await ReadChallengeAsync(id)).Status);
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Bounded(loop));
    }

    [Fact]
    public async Task A_failure_to_find_when_the_next_retry_falls_due_is_logged_on_its_own_and_is_no_queue_failure()
    {
        // The queue was read and the due Challenge attempted; only the question that sets the
        // timer failed. The engine's queue state stays healthy, and the interval still finds retries.
        string id = await QueueChallengeAsync(AuthorizationStatus.Pending);
        StubValidator validator = new();
        RecordingLogger<ValidationPool> logger = new();
        StatementsSeen statements = new() { FailingNextDue = true };
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);

        Task loop = Pool(validator, logger: logger, interceptor: statements).RunAsync(TimeSpan.FromMinutes(5), stop.Token);
        // The logger is read only once the loop has ended; until then the engine writes to it.
        using (CancellationTokenSource timeout = new(TimeSpan.FromSeconds(30)))
        {
            while ((await ReadChallengeAsync(id)).Status is not ChallengeStatus.Valid)
            {
                await Task.Delay(10, timeout.Token);
            }
        }

        await Task.Delay(200, TestContext.Current.CancellationToken);
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Bounded(loop));

        Assert.Equal(ChallengeStatus.Valid, (await ReadChallengeAsync(id)).Status);
        Assert.Contains(
            (LogLevel.Warning, "Reading when the next retry falls due failed; retries are looked for at the next look at the Validation queue."),
            logger.Entries);
        Assert.DoesNotContain(logger.Entries, entry => entry.Level is LogLevel.Error);
        Assert.Equal("the database went away", logger.Exceptions[logger.Entries.ToList().FindIndex(entry => entry.Level is LogLevel.Warning)]!.Message);
        Assert.Null(_monitor.QueueUnreadableSince);
        Assert.Null(_monitor.LastQueueFailure);
    }

    [Fact]
    public async Task An_attempt_that_fails_before_it_records_anything_is_logged_and_tried_again_at_the_next_look_rather_than_at_once()
    {
        // A fault that fails every attempt, a full database say, must not spin the loop on the
        // Challenge it leaves due.
        string id = await QueueChallengeAsync(AuthorizationStatus.Pending);
        StubValidator validator = new();
        int resolved = 0;
        RecordingLogger<ValidationPool> logger = new();
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);

        Task loop = Pool(
            validator,
            logger: logger,
            offering: () => Interlocked.Increment(ref resolved) is 1
                ? throw new InvalidOperationException("the attempt could not be set up")
                : new ChallengeOffering([validator], ChallengeOffers.Every(Http01ChallengeValidator.ChallengeType)))
            .RunAsync(TimeSpan.FromMinutes(5), stop.Token);
        await UntilAsync(() => Volatile.Read(ref resolved) == 1);
        await Task.Delay(200, TestContext.Current.CancellationToken);

        Assert.Equal(1, Volatile.Read(ref resolved));
        Assert.Equal(ChallengeStatus.Processing, (await ReadChallengeAsync(id)).Status);

        _wake.Wake();

        // The second line is the one that says the Challenge proved control: written once it is saved.
        await UntilAsync(() => Volatile.Read(ref resolved) == 2 && logger.Messages.Count == 2);
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Bounded(loop));

        Assert.Equal(ChallengeStatus.Valid, (await ReadChallengeAsync(id)).Status);
        Assert.Equal("Attempting Challenge challenge-1 failed; the other attempts went on.", logger.Messages[0]);
        Assert.Equal("the attempt could not be set up", logger.Exceptions[0]!.Message);
    }

    [Fact]
    public async Task An_attempt_that_fails_is_logged_and_the_others_still_run()
    {
        string failing = await QueueChallengeAsync(AuthorizationStatus.Pending, "1", TimeSpan.FromMinutes(3));
        string second = await QueueChallengeAsync(AuthorizationStatus.Pending, "2", TimeSpan.FromMinutes(2));
        string third = await QueueChallengeAsync(AuthorizationStatus.Pending, "3", TimeSpan.FromMinutes(1));
        StubValidator validator = new();
        int resolved = 0;
        RecordingLogger<ValidationPool> logger = new();

        await Pool(
            validator,
            logger: logger,
            offering: () => Interlocked.Increment(ref resolved) is 1
                ? throw new OperationCanceledException("a cancellation nobody asked for is a failure like any other")
                : new ChallengeOffering([validator], ChallengeOffers.Every(Http01ChallengeValidator.ChallengeType)))
            .RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Equal(ChallengeStatus.Processing, (await ReadChallengeAsync(failing)).Status);
        Assert.Equal(ChallengeStatus.Valid, (await ReadChallengeAsync(second)).Status);
        Assert.Equal(ChallengeStatus.Valid, (await ReadChallengeAsync(third)).Status);
        Assert.Contains("Attempting Challenge challenge-1 failed; the other attempts went on.", logger.Messages);
        AdminEvent reported = Assert.Single(_admin.Of(AdminEvents.UnhandledExceptionsThrown));
        Assert.Equal("System.OperationCanceledException", reported.Field(AdminFieldNames.ExceptionType));
        Assert.Equal("validation", reported.Field(AdminFieldNames.Operation));
    }

    [Fact]
    public async Task A_stop_request_while_the_queue_is_read_stops_the_engine_rather_than_being_logged_as_a_failure()
    {
        await QueueChallengeAsync(AuthorizationStatus.Pending);
        using CancellationTokenSource cancellation = new();
        StubValidator validator = new();
        RecordingLogger<ValidationPool> logger = new();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            Pool(validator, logger: logger, onContext: cancellation.Cancel).RunOnceAsync(cancellation.Token));

        Assert.Empty(validator.Requests);
        Assert.Empty(logger.Entries);
    }

    [Fact]
    public async Task A_Challenge_another_node_settled_between_the_queue_read_and_its_attempt_is_not_attempted()
    {
        string id = await QueueChallengeAsync(AuthorizationStatus.Pending);
        StubValidator validator = new();
        RecordingLogger<ValidationPool> logger = new();
        int contexts = 0;

        // The first context reads the queue, the second is the attempt's own.
        await Pool(validator, logger: logger, onContext: () =>
        {
            if (Interlocked.Increment(ref contexts) is 2)
            {
                using AcmeDbContext otherNode = NewContext();
                otherNode.Challenges.Single(challenge => challenge.Id == id)
                    .Fail(new ChallengeError("urn:ietf:params:acme:error:connection", "the other node could not reach it"));
                otherNode.SaveChanges();
            }
        }).RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Empty(validator.Requests);
        Assert.Equal("the other node could not reach it", (await ReadChallengeAsync(id)).ErrorDetail);
        // A Challenge that is no longer due is no failed attempt.
        Assert.Empty(logger.Entries);
    }

    [Fact]
    public async Task Two_nodes_that_find_the_same_Challenge_due_at_once_probe_it_once_and_record_one_outcome_and_one_Audit_Event()
    {
        // ADR 0005: each node has its own workers and turns, and nothing in memory is shared; the
        // database decides. Both nodes have read the queue before either claims the Challenge, and
        // only the node whose claim wins probes the Validation Target.
        string id = await QueueChallengeAsync(AuthorizationStatus.Pending);
        StubValidator validator = new() { Outcome = ChallengeValidationOutcome.Failure("urn:ietf:params:acme:error:connection", "no answer") };
        RecordingLogger<ValidationPool> first = new();
        RecordingLogger<ValidationPool> second = new();
        using Barrier bothQueued = new(2);
        int firstContexts = 0;
        int secondContexts = 0;

        // The first context of each node reads the queue, the second is the attempt's own, which claims.
        await Task.WhenAll(
            Pool(validator, logger: first, onContext: () => BothQueued(ref firstContexts, bothQueued)).RunOnceAsync(TestContext.Current.CancellationToken),
            Pool(validator, logger: second, onContext: () => BothQueued(ref secondContexts, bothQueued)).RunOnceAsync(TestContext.Current.CancellationToken));

        Challenge challenge = await ReadChallengeAsync(id);
        Assert.Single(validator.Requests);
        Assert.Equal(ChallengeStatus.Invalid, challenge.Status);
        Assert.Equal(AuthorizationStatus.Invalid, challenge.Authorization.Status);
        Assert.Single(_audit.Written);
        Assert.DoesNotContain(first.Entries.Concat(second.Entries), entry => entry.Level > LogLevel.Information);
        Assert.DoesNotContain(
            "Challenge challenge-1 was changed by another node while it was being attempted here; that outcome stands.",
            first.Messages.Concat(second.Messages));
    }

    private static void BothQueued(ref int contexts, Barrier bothQueued)
    {
        if (Interlocked.Increment(ref contexts) is 2)
        {
            Assert.True(bothQueued.SignalAndWait(TimeSpan.FromSeconds(30)));
        }
    }

    [Fact]
    public async Task A_Challenge_another_node_is_attempting_is_not_probed_here()
    {
        string id = await QueueChallengeAsync(AuthorizationStatus.Pending);
        GatedValidator validator = new("token-1");
        Task otherNode = Pool(validator).RunOnceAsync(TestContext.Current.CancellationToken);
        await validator.EnteredAsync("token-1");

        await Pool(validator).RunOnceAsync(TestContext.Current.CancellationToken);
        validator.Release("token-1");
        await otherNode;

        Assert.Equal(["token-1"], validator.Entered);
        Assert.Equal(ChallengeStatus.Invalid, (await ReadChallengeAsync(id)).Status);
    }

    [Fact]
    public async Task A_Challenge_another_writer_settled_between_its_claim_and_its_read_is_not_attempted()
    {
        string id = await QueueChallengeAsync(AuthorizationStatus.Pending);
        StubValidator validator = new();
        RecordingLogger<ValidationPool> logger = new();
        AfterClaim settle = new(() =>
        {
            using AcmeDbContext otherWriter = NewContext();
            otherWriter.Challenges.Single(challenge => challenge.Id == id)
                .Fail(new ChallengeError("urn:ietf:params:acme:error:connection", "the other writer settled it"));
            otherWriter.SaveChanges();
        });

        await Pool(validator, logger: logger, interceptor: settle).RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Empty(validator.Requests);
        Assert.Equal("the other writer settled it", (await ReadChallengeAsync(id)).ErrorDetail);
        Assert.Empty(logger.Entries);
    }

    [Fact]
    public async Task A_Challenge_another_writer_put_off_between_its_claim_and_its_read_is_given_back_and_attempted_when_it_falls_due()
    {
        // Found not due after its claim, the attempt saves nothing and gives the claim back, so the
        // Challenge is attempted when it falls due rather than once the claim expires.
        string id = await QueueChallengeAsync(AuthorizationStatus.Pending);
        DateTime later = _clock.GetUtcNow().UtcDateTime + TimeSpan.FromMinutes(1);
        StubValidator validator = new();
        AfterClaim putOff = new(() =>
        {
            using AcmeDbContext otherWriter = NewContext();
            otherWriter.Challenges.Single(challenge => challenge.Id == id).NextAttemptAtUtc = later;
            otherWriter.SaveChanges();
        });
        ValidationPool pool = Pool(validator, interceptor: putOff);

        await pool.RunOnceAsync(TestContext.Current.CancellationToken);
        Assert.Empty(validator.Requests);

        _clock.Advance(TimeSpan.FromMinutes(1));
        await pool.RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Single(validator.Requests);
    }

    /// <summary>Runs an action once, right after the first statement that claims a Challenge.</summary>
    private sealed class AfterClaim(Action action) : DbCommandInterceptor
    {
        private int _ran;

        public override ValueTask<int> NonQueryExecutedAsync(
            DbCommand command,
            CommandExecutedEventData eventData,
            int result,
            CancellationToken cancellationToken = default)
        {
            if (result is 1 && command.CommandText.Contains("ClaimedUntilUtc", StringComparison.Ordinal) && Interlocked.Exchange(ref _ran, 1) is 0)
            {
                action();
            }

            return base.NonQueryExecutedAsync(command, eventData, result, cancellationToken);
        }
    }

    [Fact]
    public async Task A_claim_whose_node_never_saved_expires_and_the_Challenge_is_attempted_again()
    {
        // The node that claimed it stopped for good mid-attempt, before it could record anything.
        string id = await QueueChallengeAsync(AuthorizationStatus.Pending);
        DateTime now = _clock.GetUtcNow().UtcDateTime;
        await using (AcmeDbContext deadNode = NewContext())
        {
            Assert.True(await new ChallengeStore(deadNode).ClaimAsync(id, now, now + ValidationPool.ClaimDuration, TestContext.Current.CancellationToken));
        }

        StubValidator validator = new();

        await Pool(validator).RunOnceAsync(TestContext.Current.CancellationToken);
        Assert.Empty(validator.Requests);

        _clock.Advance(ValidationPool.ClaimDuration);
        await Pool(validator).RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Single(validator.Requests);
        Assert.Equal(ChallengeStatus.Valid, (await ReadChallengeAsync(id)).Status);
    }

    [Fact]
    public void A_claim_outlasts_the_longest_attempt_with_room_to_spare()
    {
        // Every transport deadline ends an attempt well before its claim does, so that another
        // node does not take a Challenge whose attempt is still running.
        TimeSpan longest = new[] { OutboundHttpPolicy.Timeout, TlsAlpnPolicy.Timeout, DnsQueryPolicy.AttemptTimeout }.Max();

        Assert.True(ValidationPool.ClaimDuration >= 4 * longest);
    }

    [Fact]
    public async Task A_Challenge_this_node_stopped_attempting_is_attempted_at_once_by_another_node()
    {
        // A stop request gives the claim back, so that a node that recycles does not hold the
        // Challenge until the claim expires.
        string id = await QueueChallengeAsync(AuthorizationStatus.Pending);
        using CancellationTokenSource cancellation = new();
        StubValidator stopping = new() { OnValidate = cancellation.Cancel, Failure = new OperationCanceledException(cancellation.Token) };
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Pool(stopping).RunOnceAsync(cancellation.Token));
        StubValidator validator = new();

        await Pool(validator).RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Single(validator.Requests);
        Assert.Equal(ChallengeStatus.Valid, (await ReadChallengeAsync(id)).Status);
    }

    [Fact]
    public async Task A_Challenge_left_queued_by_a_lost_race_is_attempted_again_at_the_next_look_not_once_its_claim_expires()
    {
        // Another node changed the Authorization while this node was attempting its Challenge:
        // this node's outcome is dropped, and the Challenge is still processing and due.
        string id = await QueueChallengeAsync(AuthorizationStatus.Pending);
        bool raced = false;
        StubValidator validator = new()
        {
            OnValidate = () =>
            {
                if (raced)
                {
                    return;
                }

                raced = true;
                using AcmeDbContext otherNode = NewContext();
                otherNode.Authorizations.Single(authorization => authorization.Id == "authorization-1").Version = Guid.NewGuid();
                otherNode.SaveChanges();
            },
        };

        await Pool(validator).RunOnceAsync(TestContext.Current.CancellationToken);
        Assert.Equal(ChallengeStatus.Processing, (await ReadChallengeAsync(id)).Status);

        await Pool(validator).RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Equal(2, validator.Requests.Count);
        Assert.Equal(ChallengeStatus.Valid, (await ReadChallengeAsync(id)).Status);
    }

    [Fact]
    public async Task A_claim_that_cannot_be_given_back_is_logged_and_left_to_expire()
    {
        string id = await QueueChallengeAsync(AuthorizationStatus.Pending);
        StubValidator validator = new();
        RecordingLogger<ValidationPool> logger = new();
        FailingCommands failing = new();

        // The attempt is set up after its claim; it fails, and so does every statement after it.
        await Pool(
            validator,
            logger: logger,
            interceptor: failing,
            offering: () =>
            {
                failing.Failing = true;

                throw new InvalidOperationException("the attempt could not be set up");
            })
            .RunOnceAsync(TestContext.Current.CancellationToken);
        failing.Failing = false;

        Assert.Equal(
            [
                (LogLevel.Warning, "Giving back the claim on Challenge challenge-1 failed; it is attempted again once the claim expires."),
                (LogLevel.Error, "Attempting Challenge challenge-1 failed; the other attempts went on."),
            ],
            logger.Entries.Take(2));
        Assert.Equal("the attempt could not be set up", logger.Exceptions[1]!.Message);

        await Pool(validator).RunOnceAsync(TestContext.Current.CancellationToken);
        Assert.Empty(validator.Requests);

        _clock.Advance(ValidationPool.ClaimDuration);
        await Pool(validator).RunOnceAsync(TestContext.Current.CancellationToken);
        Assert.Equal(ChallengeStatus.Valid, (await ReadChallengeAsync(id)).Status);
    }

    /// <summary>Fails every statement the engine sends while <see cref="Failing"/> is set, as a database that went away would.</summary>
    private sealed class FailingCommands : DbCommandInterceptor
    {
        public volatile bool Failing;

        public override ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default) =>
            Failing ? throw new InvalidOperationException("the database went away") : base.NonQueryExecutingAsync(command, eventData, result, cancellationToken);

        public override ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default) =>
            Failing ? throw new InvalidOperationException("the database went away") : base.ReaderExecutingAsync(command, eventData, result, cancellationToken);
    }

    [Fact]
    public async Task A_stop_request_starts_no_further_attempt_and_reaches_the_ones_running()
    {
        await QueueChallengeAsync(AuthorizationStatus.Pending, "1", TimeSpan.FromMinutes(3));
        await QueueChallengeAsync(AuthorizationStatus.Pending, "2", TimeSpan.FromMinutes(2));
        await QueueChallengeAsync(AuthorizationStatus.Pending, "3", TimeSpan.FromMinutes(1));
        GatedValidator validator = new("token-1", "token-2", "token-3");
        using CancellationTokenSource cancellation = new();

        Task cycle = Pool(validator, concurrency: 2).RunOnceAsync(cancellation.Token);
        await validator.EnteredAsync("token-1");
        await validator.EnteredAsync("token-2");
        await cancellation.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Bounded(cycle));

        Assert.Equal(["token-1", "token-2"], validator.Entered.Order());
        Assert.Empty(_audit.Written);

        foreach (string id in new[] { "challenge-1", "challenge-2", "challenge-3" })
        {
            Assert.Equal(ChallengeStatus.Processing, (await ReadChallengeAsync(id)).Status);
        }
    }

    [Fact]
    public async Task A_stop_request_ends_the_loop_once_the_attempts_running_have_ended()
    {
        await QueueChallengeAsync(AuthorizationStatus.Pending);
        GatedValidator validator = new("token-1");
        using CancellationTokenSource stop = new();

        Task loop = Pool(validator).RunAsync(TimeSpan.FromMinutes(5), stop.Token);
        await validator.EnteredAsync("token-1");
        await stop.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Bounded(loop));
        Assert.Equal(ChallengeStatus.Processing, (await ReadChallengeAsync("challenge-1")).Status);
    }

    [Fact]
    public async Task An_Account_whose_due_work_ran_out_queues_again_as_one_not_yet_served_by_how_long_its_new_work_has_waited()
    {
        // A is served first and then has nothing due, while B's backlog goes on. During B's first
        // attempt A answers again, and so does N, never served. A's new Challenge has waited longer
        // than N's, and A gave up its place when its work ran out, so A goes first. Had A kept its
        // old turn, N would go before it.
        QueueBacklog("account-a", 1, overdue: TimeSpan.FromHours(2));
        QueueBacklog("account-b", 3);
        StubValidator validator = new()
        {
            OnRequest = request =>
            {
                if (request.Token == "token-account-b-1")
                {
                    QueueBacklog("account-a", 1, overdue: TimeSpan.FromMinutes(30), first: 2);
                    QueueBacklog("account-n", 1, overdue: TimeSpan.FromMinutes(10));
                }
            },
        };

        await Pool(validator, concurrency: 1).RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Equal(
            ["token-account-a-1", "token-account-b-1", "token-account-a-2", "token-account-n-1", "token-account-b-2", "token-account-b-3"],
            validator.Requests.Select(request => request.Token));
    }

    [Fact]
    public async Task A_single_pass_attempts_a_Challenge_once_even_where_its_retry_falls_due_at_once()
    {
        // A retry schedule of no delay leaves the Challenge due again as soon as its attempt is
        // saved; it waits for the next pass.
        string id = await QueueChallengeAsync(AuthorizationStatus.Pending);
        StubValidator validator = new() { Outcome = ChallengeValidationOutcome.Failure("urn:ietf:params:acme:error:connection", "no answer") };

        await Pool(validator, retryDelays: ["00:00:00"]).RunOnceAsync(TestContext.Current.CancellationToken);
        Challenge challenge = await ReadChallengeAsync(id);

        Assert.Single(validator.Requests);
        Assert.Equal(ChallengeStatus.Processing, challenge.Status);
        Assert.Equal(AuthorizationStatus.Pending, challenge.Authorization.Status);
    }

    [Fact]
    public async Task The_loop_attempts_a_retry_that_falls_due_at_once_at_the_look_the_end_of_the_failed_attempt_starts()
    {
        // An attempt that ran to its end gives its Challenge back to the queue: a retry due at once
        // is taken at the look the attempt's end starts, without a wake or a tick.
        string id = await QueueChallengeAsync(AuthorizationStatus.Pending);
        StubValidator validator = new() { Outcome = ChallengeValidationOutcome.Failure("urn:ietf:params:acme:error:connection", "no answer") };
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);

        Task loop = Pool(validator, retryDelays: ["00:00:00"]).RunAsync(TimeSpan.FromMinutes(5), stop.Token);
        await UntilAsync(() => _audit.Written.Count == 1);
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Bounded(loop));

        Assert.Equal(2, validator.Requests.Count);
        Assert.Equal(AuthorizationStatus.Invalid, (await ReadChallengeAsync(id)).Authorization.Status);
    }

    [Fact]
    public async Task A_Challenge_taken_again_after_an_attempt_that_recorded_nothing_is_not_attempted_twice_at_once_at_a_later_wake()
    {
        // The first attempt fails before it records anything, so the Challenge waits for a wake,
        // which gives it back to be attempted again. A later wake, for a Challenge that has fallen
        // due since, starts that one, not the one already being attempted a second time.
        _ = await QueueChallengeAsync(AuthorizationStatus.Pending, "1", TimeSpan.FromMinutes(2));
        _ = await QueueChallengeAsync(AuthorizationStatus.Pending, "2", TimeSpan.FromMinutes(-1));
        HoldingValidator validator = new();
        int resolved = 0;
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);

        Task loop = Pool(
            validator,
            concurrency: 2,
            offering: () => Interlocked.Increment(ref resolved) is 1
                ? throw new InvalidOperationException("the attempt could not be set up")
                : new ChallengeOffering([validator], ChallengeOffers.Every(Http01ChallengeValidator.ChallengeType)))
            .RunAsync(TimeSpan.FromMinutes(5), stop.Token);

        // A wake may come before the failed attempt is noted; one after it gives the Challenge back.
        await UntilAsync(() =>
        {
            _wake.Wake();

            return !validator.Entered.IsEmpty;
        });
        _clock.Advance(TimeSpan.FromMinutes(1));
        _wake.Wake();
        await UntilAsync(() => validator.Entered.Count == 2);

        Assert.Equal(["token-1", "token-2"], validator.Entered.ToArray());

        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Bounded(loop));
    }

    [Fact]
    public async Task A_Challenge_taken_again_after_an_attempt_that_recorded_nothing_is_not_started_twice_before_its_second_attempt_claims_it()
    {
        // Until the second attempt has claimed it, the Challenge is still queued in the database,
        // so only what the engine itself has taken keeps a later wake from starting it once more
        // and spending the other worker on it, while a Challenge that has fallen due since waits.
        _ = await QueueChallengeAsync(AuthorizationStatus.Pending, "1", TimeSpan.FromMinutes(2));
        _ = await QueueChallengeAsync(AuthorizationStatus.Pending, "2", TimeSpan.FromMinutes(-1));
        HoldingValidator validator = new();
        HeldClaims claims = new("challenge-1", passing: 2);
        int resolved = 0;
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);

        Task loop = Pool(
            validator,
            concurrency: 2,
            offering: () => Interlocked.Increment(ref resolved) is 1
                ? throw new InvalidOperationException("the attempt could not be set up")
                : new ChallengeOffering([validator], ChallengeOffers.Every(Http01ChallengeValidator.ChallengeType)),
            interceptor: claims)
            .RunAsync(TimeSpan.FromMinutes(5), stop.Token);

        try
        {
            // The first attempt claims the Challenge and gives the claim back; the second is held
            // at its claim.
            await UntilAsync(() =>
            {
                _wake.Wake();

                return claims.Held > 0;
            });
            _clock.Advance(TimeSpan.FromMinutes(1));
            _wake.Wake();
            await UntilAsync(() => validator.Entered.Contains("token-2"));

            claims.Release();
            await UntilAsync(() => validator.Entered.Count == 2);

            Assert.Equal(["token-2", "token-1"], validator.Entered.ToArray());
        }
        finally
        {
            claims.Release();
            await stop.CancelAsync();
        }

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Bounded(loop));
    }

    /// <summary>
    /// Lets the first <paramref name="passing"/> statements that claim a Challenge or give its claim
    /// back through, and holds every later one until released.
    /// </summary>
    private sealed class HeldClaims(string challengeId, int passing) : DbCommandInterceptor
    {
        private readonly TaskCompletionSource _released = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _seen;
        private int _held;

        public int Held => Volatile.Read(ref _held);

        public void Release() => _released.TrySetResult();

        public override async ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default)
        {
            if (command.CommandText.Contains("ClaimedUntilUtc", StringComparison.Ordinal)
                && command.Parameters.Cast<DbParameter>().Any(parameter => challengeId.Equals(parameter.Value))
                && Interlocked.Increment(ref _seen) > passing)
            {
                Interlocked.Increment(ref _held);
                await _released.Task.WaitAsync(cancellationToken);
            }

            return result;
        }
    }

    [Fact]
    public async Task Reads_no_queue_once_stopping()
    {
        await QueueChallengeAsync(AuthorizationStatus.Pending);
        using CancellationTokenSource cancellation = new();
        await cancellation.CancelAsync();
        int contexts = 0;

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            Pool(new StubValidator(), onContext: () => Interlocked.Increment(ref contexts)).RunOnceAsync(cancellation.Token));

        Assert.Equal(0, Volatile.Read(ref contexts));
    }

    [Fact]
    public async Task Reads_no_queue_while_no_worker_is_free()
    {
        // With no worker free a look could start nothing, so the queue is not read. A single pass
        // meets that only where no worker is set at all, which the options pipeline refuses in a
        // deployment; the loop meets it whenever a wake comes while every worker is busy.
        await QueueChallengeAsync(AuthorizationStatus.Pending);
        StubValidator validator = new();
        int contexts = 0;

        await Pool(validator, concurrency: 0, onContext: () => Interlocked.Increment(ref contexts)).RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Equal(0, Volatile.Read(ref contexts));
        Assert.Empty(validator.Requests);
    }

    /// <summary>
    /// Records each attempt as it reaches it, the same Challenge as often as it does, and holds
    /// every attempt until the run stops.
    /// </summary>
    private sealed class HoldingValidator : IChallengeValidator
    {
        public string Type => Http01ChallengeValidator.ChallengeType;

        public ConcurrentQueue<string> Entered { get; } = new();

        public bool Supports(Identifier identifier) => true;

        public async Task<ChallengeValidationOutcome> ValidateAsync(ChallengeValidationRequest request, CancellationToken cancellationToken)
        {
            Entered.Enqueue(request.Token);
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);

            return ChallengeValidationOutcome.Failure("urn:ietf:params:acme:error:connection", "no answer");
        }
    }

    /// <summary>
    /// A Validation Target that does not answer, for the tokens given: the attempt waits for the
    /// transport deadline on the engine's clock, then fails for good. Any other token fails at
    /// once. Records when, on that clock, each attempt reached it.
    /// </summary>
    private sealed class StallingValidator(TimeProvider clock, params string[] stalling) : IChallengeValidator
    {
        /// <summary>The transport deadline of every Challenge type (#1148).</summary>
        public static readonly TimeSpan Deadline = TimeSpan.FromSeconds(30);

        private readonly ConcurrentDictionary<string, int> _runningByAccount = new();
        private readonly ConcurrentDictionary<string, int> _mostByAccount = new();
        private int _running;
        private int _most;

        public string Type => Http01ChallengeValidator.ChallengeType;

        public ConcurrentDictionary<string, DateTimeOffset> Entered { get; } = new();

        public int MostAtOnce => Volatile.Read(ref _most);

        public int MostAtOnceFor(string accountId) => _mostByAccount.GetValueOrDefault(accountId);

        public bool Supports(Identifier identifier) => true;

        public async Task<ChallengeValidationOutcome> ValidateAsync(ChallengeValidationRequest request, CancellationToken cancellationToken)
        {
            int running = Interlocked.Increment(ref _running);
            int ofAccount = _runningByAccount.AddOrUpdate(request.AccountId, 1, (_, count) => count + 1);

            lock (_mostByAccount)
            {
                _most = Math.Max(_most, running);
                _mostByAccount[request.AccountId] = Math.Max(_mostByAccount.GetValueOrDefault(request.AccountId), ofAccount);
            }

            // The deadline is armed before the attempt says it has arrived, so that a test that
            // moves the clock once it has finds the deadline there to end.
            DateTimeOffset entered = clock.GetUtcNow();
            Task deadline = stalling.Contains(request.Token) ? Task.Delay(Deadline, clock, cancellationToken) : Task.CompletedTask;
            Entered[request.Token] = entered;

            try
            {
                // Never on the thread that moves the clock: the attempt goes on to the database,
                // which that thread may be waiting to read.
                await deadline.ConfigureAwait(ConfigureAwaitOptions.ForceYielding);

                return ChallengeValidationOutcome.Failure("urn:ietf:params:acme:error:connection", "no answer");
            }
            finally
            {
                _runningByAccount.AddOrUpdate(request.AccountId, 0, (_, count) => count - 1);
                Interlocked.Decrement(ref _running);
            }
        }
    }

    /// <summary>
    /// Fails every Challenge for good, once let go. The ones it was given tokens for wait to be
    /// released; any other is answered at once.
    /// </summary>
    private sealed class GatedValidator(params string[] gated) : IChallengeValidator
    {
        private readonly Dictionary<string, TaskCompletionSource> _gates = gated.ToDictionary(
            token => token,
            _ => new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously));

        private readonly Dictionary<string, TaskCompletionSource> _entries = gated.ToDictionary(
            token => token,
            _ => new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously));

        private int _running;

        public string Type => Http01ChallengeValidator.ChallengeType;

        public ConcurrentQueue<string> EnteredTokens { get; } = new();

        public IEnumerable<string> Entered => EnteredTokens.ToArray();

        public int MostAtOnce { get; private set; }

        public bool Supports(Identifier identifier) => true;

        public Task EnteredAsync(string token) => _entries[token].Task.WaitAsync(TimeSpan.FromSeconds(30));

        public void Release(string token) => _gates[token].SetResult();

        public async Task<ChallengeValidationOutcome> ValidateAsync(ChallengeValidationRequest request, CancellationToken cancellationToken)
        {
            EnteredTokens.Enqueue(request.Token);
            int running = Interlocked.Increment(ref _running);

            lock (_gates)
            {
                MostAtOnce = Math.Max(MostAtOnce, running);
            }

            try
            {
                if (_gates.TryGetValue(request.Token, out TaskCompletionSource? gate))
                {
                    _entries[request.Token].SetResult();
                    await gate.Task.WaitAsync(cancellationToken);
                }

                return ChallengeValidationOutcome.Failure("urn:ietf:params:acme:error:connection", "no answer");
            }
            finally
            {
                Interlocked.Decrement(ref _running);
            }
        }
    }

    /// <summary>
    /// Lets one context at a time use the database: a query, or a save from its first command to its
    /// last. The tests' one SQLite connection cannot hold two transactions, refuses a command from
    /// another context while one is pending, and is not safe to use from two threads at once. On SQL
    /// Server, where every context has a connection of its own, none of this is needed.
    /// </summary>
    /// <remarks>
    /// A context also gives its turn back when its connection closes, whatever it still holds: a
    /// context with a closed connection uses the database no more. EF Core raises neither
    /// DataReaderDisposing nor CommandCanceled for a query cancelled while it reads the rows it
    /// buffers (the execution strategy retries, so it buffers), only ConnectionClosed; without this,
    /// the turn stayed taken, the next statement of the engine waited for it for ever, and a stop
    /// request that cancelled a look at the queue at that moment hung the run (#1548).
    /// </remarks>
    private sealed class Turns : DbCommandInterceptor, ISaveChangesInterceptor, IDbConnectionInterceptor, IDisposable
    {
        private const string TurnNotGivenBack = "No context gave its turn at the database back within 30 seconds.";

        /// <summary>
        /// Far longer than any statement here takes, and a bound: a turn that is never given back
        /// fails the statement waiting for it rather than hanging the test (#1548).
        /// </summary>
        private static readonly TimeSpan s_turnWait = TimeSpan.FromSeconds(30);

        private readonly SemaphoreSlim _turn = new(1, 1);
        private DbContext? _holder;
        private int _depth;

        /// <summary>The text of every query an attempt's context has run.</summary>
        public ConcurrentQueue<string> Commands { get; } = new();

        public void Dispose() => _turn.Dispose();

        public InterceptionResult<int> SavingChanges(DbContextEventData eventData, InterceptionResult<int> result)
        {
            Take(eventData.Context);

            return result;
        }

        public async ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default)
        {
            await TakeAsync(eventData.Context, cancellationToken);

            return result;
        }

        public int SavedChanges(SaveChangesCompletedEventData eventData, int result)
        {
            Give(eventData.Context);

            return result;
        }

        public ValueTask<int> SavedChangesAsync(SaveChangesCompletedEventData eventData, int result, CancellationToken cancellationToken = default)
        {
            Give(eventData.Context);

            return ValueTask.FromResult(result);
        }

        public void SaveChangesFailed(DbContextErrorEventData eventData) => Give(eventData.Context);

        public Task SaveChangesFailedAsync(DbContextErrorEventData eventData, CancellationToken cancellationToken = default)
        {
            Give(eventData.Context);

            return Task.CompletedTask;
        }

        public InterceptionResult ThrowingConcurrencyException(ConcurrencyExceptionEventData eventData, InterceptionResult result)
        {
            Give(eventData.Context);

            return result;
        }

        public ValueTask<InterceptionResult> ThrowingConcurrencyExceptionAsync(
            ConcurrencyExceptionEventData eventData,
            InterceptionResult result,
            CancellationToken cancellationToken = default)
        {
            Give(eventData.Context);

            return ValueTask.FromResult(result);
        }

        public void SaveChangesCanceled(DbContextEventData eventData) => Give(eventData.Context);

        public Task SaveChangesCanceledAsync(DbContextEventData eventData, CancellationToken cancellationToken = default)
        {
            Give(eventData.Context);

            return Task.CompletedTask;
        }

        public override InterceptionResult<DbDataReader> ReaderExecuting(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result)
        {
            Take(eventData.Context);
            Commands.Enqueue(command.CommandText);

            return result;
        }

        public override async ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default)
        {
            await TakeAsync(eventData.Context, cancellationToken);
            Commands.Enqueue(command.CommandText);

            return result;
        }

        public override InterceptionResult DataReaderDisposing(DbCommand command, DataReaderDisposingEventData eventData, InterceptionResult result)
        {
            Give(eventData.Context);

            return result;
        }

        public override InterceptionResult<int> NonQueryExecuting(DbCommand command, CommandEventData eventData, InterceptionResult<int> result)
        {
            Take(eventData.Context);

            return result;
        }

        public override async ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default)
        {
            await TakeAsync(eventData.Context, cancellationToken);

            return result;
        }

        public override int NonQueryExecuted(DbCommand command, CommandExecutedEventData eventData, int result)
        {
            Give(eventData.Context);

            return result;
        }

        public override ValueTask<int> NonQueryExecutedAsync(
            DbCommand command,
            CommandExecutedEventData eventData,
            int result,
            CancellationToken cancellationToken = default)
        {
            Give(eventData.Context);

            return ValueTask.FromResult(result);
        }

        public override InterceptionResult<object> ScalarExecuting(DbCommand command, CommandEventData eventData, InterceptionResult<object> result)
        {
            Take(eventData.Context);

            return result;
        }

        public override async ValueTask<InterceptionResult<object>> ScalarExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<object> result,
            CancellationToken cancellationToken = default)
        {
            await TakeAsync(eventData.Context, cancellationToken);

            return result;
        }

        public override object? ScalarExecuted(DbCommand command, CommandExecutedEventData eventData, object? result)
        {
            Give(eventData.Context);

            return result;
        }

        public override ValueTask<object?> ScalarExecutedAsync(
            DbCommand command,
            CommandExecutedEventData eventData,
            object? result,
            CancellationToken cancellationToken = default)
        {
            Give(eventData.Context);

            return ValueTask.FromResult(result);
        }

        public override void CommandFailed(DbCommand command, CommandErrorEventData eventData) => Give(eventData.Context);

        public override Task CommandFailedAsync(DbCommand command, CommandErrorEventData eventData, CancellationToken cancellationToken = default)
        {
            Give(eventData.Context);

            return Task.CompletedTask;
        }

        public void ConnectionClosed(DbConnection connection, ConnectionEndEventData eventData) => GiveAll(eventData.Context);

        public Task ConnectionClosedAsync(DbConnection connection, ConnectionEndEventData eventData)
        {
            GiveAll(eventData.Context);

            return Task.CompletedTask;
        }

        public override void CommandCanceled(DbCommand command, CommandEndEventData eventData) => Give(eventData.Context);

        public override Task CommandCanceledAsync(DbCommand command, CommandEndEventData eventData, CancellationToken cancellationToken = default)
        {
            Give(eventData.Context);

            return Task.CompletedTask;
        }

        public void Take(DbContext? context)
        {
            if (ReferenceEquals(_holder, context))
            {
                _depth++;

                return;
            }

            if (!_turn.Wait(s_turnWait))
            {
                throw new TimeoutException(TurnNotGivenBack);
            }

            _holder = context;
            _depth = 1;
        }

        private async ValueTask TakeAsync(DbContext? context, CancellationToken cancellationToken)
        {
            if (ReferenceEquals(_holder, context))
            {
                _depth++;

                return;
            }

            if (!await _turn.WaitAsync(s_turnWait, cancellationToken))
            {
                throw new TimeoutException(TurnNotGivenBack);
            }

            _holder = context;
            _depth = 1;
        }

        // Giving back what the context does not hold is ignored: a save that fails reports it twice.
        public void Give(DbContext? context)
        {
            if (!ReferenceEquals(_holder, context) || _depth is 0)
            {
                return;
            }

            if (--_depth is 0)
            {
                _holder = null;
                _turn.Release();
            }
        }

        /// <summary>Gives the turn back however deep the context holds it; see the remarks above.</summary>
        private void GiveAll(DbContext? context)
        {
            if (!ReferenceEquals(_holder, context) || _depth is 0)
            {
                return;
            }

            _depth = 0;
            _holder = null;
            _turn.Release();
        }
    }

    private sealed class StubValidator : IChallengeValidator
    {
        public string Type => Http01ChallengeValidator.ChallengeType;

        public List<ChallengeValidationRequest> Requests { get; } = [];

        public Action? OnValidate { get; init; }

        public Action<ChallengeValidationRequest>? OnRequest { get; init; }

        public ChallengeValidationOutcome Outcome { get; init; } = ChallengeValidationOutcome.Success;

        public Exception? Failure { get; init; }

        public bool Supports(Identifier identifier) => true;

        public Task<ChallengeValidationOutcome> ValidateAsync(ChallengeValidationRequest request, CancellationToken cancellationToken)
        {
            Requests.Add(request);
            OnValidate?.Invoke();
            OnRequest?.Invoke(request);

            return Failure is null
                ? Task.FromResult(Outcome)
                : Task.FromException<ChallengeValidationOutcome>(Failure);
        }
    }

    private sealed class StaticOptionsMonitor(ValidationOptions value) : IOptionsMonitor<ValidationOptions>
    {
        public ValidationOptions CurrentValue => value;

        public ValidationOptions Get(string? name) => value;

        public IDisposable? OnChange(Action<ValidationOptions, string?> listener) => null;
    }
}
