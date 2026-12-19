using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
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
/// Two Challenges of one Authorization, an http-01 that proves control and a dns-01 that fails
/// for good, attempted at the same time by two workers of the Validation engine, each in a scope
/// and a connection of its own: one Account may hold two workers.
/// Both read the Authorization as pending; only one outcome may stand, and with it at most one
/// AuthorizationFailed Audit Event. The Authorization's version is what decides: the attempt that
/// saves second finds it changed and drops its own outcome whole. SQL Server tier only
/// (<see cref="AllAtOnce"/>): the fast suite's one SQLite connection would serialise the saves.
/// </summary>
public sealed class ParallelChallengeSettlementTests : IDisposable
{
    private const string HttpChallenge = "challenge-http";
    private const string DnsChallenge = "challenge-dns";

    private readonly TestDatabaseConnection _database = TestDatabaseConnection.Open();
    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(2026, 3, 1, 12, 0, 0, TimeSpan.Zero));
    private readonly FakeAuditSink _audit = new();
    private readonly FakeAdminEventSink _admin = new();
    private readonly RecordingFailedValidationCounter _failures = new();
    private readonly CorrelationContext _correlation = new(NullLogger<CorrelationContext>.Instance);
    private readonly GatedValidator _http = new(Http01ChallengeValidator.ChallengeType, ChallengeValidationOutcome.Success);
    private readonly GatedValidator _dns = new(
        Dns01ChallengeValidator.ChallengeType,
        ChallengeValidationOutcome.Failure("urn:ietf:params:acme:error:incorrectResponse", "no such record"));

    private readonly ValidationWake _wake = new();
    private ServiceProvider? _provider;

    public void Dispose()
    {
        _provider?.Dispose();
        _wake.Dispose();
        _database.Dispose();
    }

    /// <summary>Which attempt saves first; both have read the Authorization before either saves.</summary>
    public enum Settling
    {
        /// <summary>The http-01 attempt saves, then the dns-01 attempt.</summary>
        ValidFirst,

        /// <summary>The dns-01 attempt saves, then the http-01 attempt.</summary>
        InvalidFirst,

        /// <summary>Both are let go at the same moment, and the database decides.</summary>
        Together,
    }

    [Theory]
    [InlineData(Settling.ValidFirst)]
    [InlineData(Settling.InvalidFirst)]
    [InlineData(Settling.Together)]
    public async Task Of_two_Challenges_settling_one_Authorization_with_conflicting_outcomes_at_once_exactly_one_outcome_stands(Settling settling)
    {
        AllAtOnce.RequireSqlServer();
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await QueueBothChallengesAsync(cancellationToken);
        Task cycle = Pool().RunOnceAsync(cancellationToken);
        await _http.Entered.WaitAsync(TimeSpan.FromSeconds(30), cancellationToken);
        await _dns.Entered.WaitAsync(TimeSpan.FromSeconds(30), cancellationToken);

        switch (settling)
        {
            case Settling.ValidFirst:
                _http.Release();
                await UntilAsync(HttpChallenge, ChallengeStatus.Valid, cancellationToken);
                _dns.Release();
                break;
            case Settling.InvalidFirst:
                _dns.Release();
                await UntilAsync(DnsChallenge, ChallengeStatus.Invalid, cancellationToken);
                _http.Release();
                break;
            default:
                await AllAtOnce.RunAsync<bool>([() => Task.FromResult(_http.Release()), () => Task.FromResult(_dns.Release())]);
                break;
        }

        await cycle;
        (AuthorizationStatus authorization, ChallengeStatus http, ChallengeStatus dns) = await ReadAsync(cancellationToken);
        int failedEvents = _audit.Written.Count(written => written.Id == AuditEvents.AuthorizationFailed.Id);

        // The winner's outcome, whole; the loser's Challenge is left queued, for the next look at the
        // queue to withdraw or fail against the Authorization the winner settled.
        bool validStands = authorization is AuthorizationStatus.Valid;
        Assert.Equal(validStands ? ChallengeStatus.Valid : ChallengeStatus.Processing, http);
        Assert.Equal(validStands ? ChallengeStatus.Processing : ChallengeStatus.Invalid, dns);
        Assert.Equal(validStands ? 0 : 1, failedEvents);
        Assert.Equal(failedEvents, _failures.Counted.Count);

        if (settling is not Settling.Together)
        {
            Assert.Equal(
                settling is Settling.ValidFirst ? AuthorizationStatus.Valid : AuthorizationStatus.Invalid,
                authorization);
        }
        else
        {
            Assert.Contains(authorization, new[] { AuthorizationStatus.Valid, AuthorizationStatus.Invalid });
        }
    }

    private ValidationPool Pool()
    {
        ServiceCollection services = new();
        services.AddScoped(_ => _database.NewContext());
        DbContextOptionsBuilder<AcmeDbContext> options = new();
        _database.Configure(options);
        services.AddSingleton(options.Options);
        services.AddScoped<ChallengeStore>();
        services.AddScoped<OrderStore>();
        services.AddScoped(_ => new ChallengeOffering(
            [_http, _dns],
            ChallengeOffers.Every(Http01ChallengeValidator.ChallengeType, Dns01ChallengeValidator.ChallengeType)));
        _provider = services.BuildServiceProvider();

        // No retry: a failed attempt fails the Authorization for good.
        return new ValidationPool(
            _provider.GetRequiredService<IServiceScopeFactory>(),
            new StaticOptionsMonitor(new ValidationOptions { RetryDelays = [], MaximumConcurrentAttempts = 2, MaximumConcurrentAttemptsPerAccount = 2 }),
            _clock,
            _wake,
            _audit,
            _failures,
            new ValidationEngineMonitor(),
            _correlation,
            new ValidationEgressMonitor(new AdminConditionTrackers(new AdminEventFloodControl(_admin, _clock, NullLogger<AdminEventFloodControl>.Instance), _clock), _clock, NullLogger<ValidationEgressMonitor>.Instance),
            new UnhandledExceptionReporter(new AdminConditionTrackers(new AdminEventFloodControl(_admin, _clock, NullLogger<AdminEventFloodControl>.Instance), _clock)),
            new ClientFailureMonitor(new AdminConditionTrackers(new AdminEventFloodControl(_admin, _clock, NullLogger<AdminEventFloodControl>.Instance), _clock), () => 3),
            new DatabaseBusyMonitor(new AdminConditionTrackers(new AdminEventFloodControl(_admin, _clock, NullLogger<AdminEventFloodControl>.Instance), _clock), _correlation, DatabaseFailure.BusyReason),
            NullLogger<ValidationPool>.Instance);
    }

    /// <summary>A pending Authorization of a pending Order, with both of its Challenges queued and due.</summary>
    private async Task QueueBothChallengesAsync(CancellationToken cancellationToken)
    {
        await using AcmeDbContext context = _database.NewContext();
        _database.CreateSchema(context);
        DateTime now = _clock.GetUtcNow().UtcDateTime;
        context.Accounts.Add(new Account
        {
            Id = "account-1",
            Thumbprint = TestHashes.Base64Url("thumbprint-1"),
            PublicKey = "{}",
            CreatedAtUtc = now,
            LastSeenAtUtc = now,
        });
        Authorization authorization = new()
        {
            CreatedAtUtc = now,
            Id = "authorization-1",
            AccountId = "account-1",
            IdentifierType = IdentifierType.Dns,
            IdentifierValue = "host.example.test",
            ExpiresAtUtc = now + Authorization.PendingLifetime,
        };
        context.Authorizations.Add(authorization);

        foreach ((string id, string type) in new[] { (HttpChallenge, Http01ChallengeValidator.ChallengeType), (DnsChallenge, Dns01ChallengeValidator.ChallengeType) })
        {
            context.Challenges.Add(new Challenge
            {
                CreatedAtUtc = now,
                Id = id,
                AuthorizationId = authorization.Id,
                Type = type,
                Token = "token-" + type,
                Status = ChallengeStatus.Processing,
                NextAttemptAtUtc = now,
            });
        }

        Order order = new()
        {
            Id = "order-1",
            AccountId = "account-1",
            IdentifierSetHash = TestHashes.LowercaseHex("hash"),
            CreatedAtUtc = now,
            ExpiresAtUtc = now + Order.Lifetime,
        };
        order.Authorizations.Add(authorization);
        context.Orders.Add(order);
        await context.SaveChangesAsync(cancellationToken);
    }

    private async Task<(AuthorizationStatus Authorization, ChallengeStatus Http, ChallengeStatus Dns)> ReadAsync(CancellationToken cancellationToken)
    {
        await using AcmeDbContext context = _database.NewContext();
        Dictionary<string, ChallengeStatus> challenges = await context.Challenges
            .AsNoTracking()
            .ToDictionaryAsync(challenge => challenge.Id, challenge => challenge.Status, cancellationToken);
        Authorization authorization = await context.Authorizations.AsNoTracking().SingleAsync(cancellationToken);

        return (authorization.Status, challenges[HttpChallenge], challenges[DnsChallenge]);
    }

    /// <summary>Waits until the first attempt let go has saved its outcome.</summary>
    private async Task UntilAsync(string challengeId, ChallengeStatus status, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(30));

        while (true)
        {
            await using AcmeDbContext context = _database.NewContext();

            if (await context.Challenges.AsNoTracking().AnyAsync(challenge => challenge.Id == challengeId && challenge.Status == status, timeout.Token))
            {
                return;
            }

            await Task.Delay(20, timeout.Token);
        }
    }

    /// <summary>Answers with the given outcome once let go, and says when an attempt has reached it.</summary>
    private sealed class GatedValidator(string type, ChallengeValidationOutcome outcome) : IChallengeValidator
    {
        private readonly TaskCompletionSource _entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _gate = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public string Type => type;

        public Task Entered => _entered.Task;

        public bool Supports(Identifier identifier) => true;

        public bool Release() => _gate.TrySetResult();

        public async Task<ChallengeValidationOutcome> ValidateAsync(ChallengeValidationRequest request, CancellationToken cancellationToken)
        {
            _entered.TrySetResult();
            await _gate.Task.WaitAsync(cancellationToken);

            return outcome;
        }
    }
}
