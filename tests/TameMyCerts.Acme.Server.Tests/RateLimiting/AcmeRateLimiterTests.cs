using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Server.Protocol;
using TameMyCerts.Acme.Server.RateLimiting;

namespace TameMyCerts.Acme.Server.Tests.RateLimiting;

/// <summary>
/// What a limit answers when asked: either that there was a permit, or the finished
/// <c>rateLimited</c> problem, naming what it counts against and exactly how long is left in its
/// window (RFC 8555 §6.6); and, for a limit on failures, that only a failed piece of work spends a
/// permit, and that the look before the work and the take after it give the same answer.
/// </summary>
/// <remarks>Every window runs on a fake clock, so every time left asserted here is exact.</remarks>
public sealed class AcmeRateLimiterTests
{
    private const string Address = "192.0.2.1";

    private static readonly TimeSpan s_hour = TimeSpan.FromHours(1);

    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(2026, 3, 1, 12, 0, 0, TimeSpan.Zero));

    [Fact]
    public async Task A_permit_is_granted_while_the_window_has_one()
    {
        using NonceRateLimiter limiter = new(Options(nonce: 2), _clock, NullLogger<NonceRateLimiter>.Instance);

        Assert.Null(await limiter.RefusalAsync(Address, TestContext.Current.CancellationToken));
        Assert.Null(await limiter.RefusalAsync(Address, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_spent_window_is_answered_with_the_rateLimited_problem_naming_the_address_and_the_time_left()
    {
        using NonceRateLimiter limiter = new(Options(nonce: 1), _clock, NullLogger<NonceRateLimiter>.Instance);
        await limiter.RefusalAsync(Address, TestContext.Current.CancellationToken);
        _clock.Advance(TimeSpan.FromMinutes(12) + TimeSpan.FromMilliseconds(500));

        AcmeProblem? refusal = await limiter.RefusalAsync(Address, TestContext.Current.CancellationToken);

        Assert.NotNull(refusal);
        Assert.Equal(AcmeProblemTypes.RateLimited, refusal.Type);
        Assert.Equal(StatusCodes.Status429TooManyRequests, refusal.Status);
        Assert.Equal(TimeSpan.FromMinutes(47) + TimeSpan.FromSeconds(59.5), refusal.RetryAfter);

        // Rounded up to whole seconds, so that the client does not come back before the window ends.
        Assert.Equal(
            "Too many requests from this address; retry after 2880 seconds. This limit applies per ACME Server node.",
            refusal.Detail);
    }

    [Fact]
    public async Task A_limit_counted_against_the_Account_names_the_Account()
    {
        RateLimitingOptions options = new() { NewOrder = new() { PermitLimit = 1, Window = s_hour } };
        using NewOrderRateLimiter limiter = new(new ReloadableOptions(options), _clock, NullLogger<NewOrderRateLimiter>.Instance);
        await limiter.RefusalAsync("account", TestContext.Current.CancellationToken);

        AcmeProblem? refusal = await limiter.RefusalAsync("account", TestContext.Current.CancellationToken);

        Assert.NotNull(refusal);
        Assert.Equal(
            "Too many requests from this Account; retry after 3600 seconds. This limit applies per ACME Server node.",
            refusal.Detail);
    }

    [Fact]
    public async Task Each_partition_key_has_a_window_of_its_own()
    {
        using NonceRateLimiter limiter = new(Options(nonce: 1), _clock, NullLogger<NonceRateLimiter>.Instance);
        await limiter.RefusalAsync(Address, TestContext.Current.CancellationToken);

        Assert.Null(await limiter.RefusalAsync("192.0.2.2", TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Nothing_is_refused_while_rate_limiting_is_switched_off()
    {
        RateLimitingOptions options = new() { Enabled = false, Nonce = new() { PermitLimit = 1, Window = s_hour } };
        using NonceRateLimiter limiter = new(new ReloadableOptions(options), _clock, NullLogger<NonceRateLimiter>.Instance);
        await limiter.RefusalAsync(Address, TestContext.Current.CancellationToken);

        Assert.Null(await limiter.RefusalAsync(Address, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_request_already_cancelled_takes_no_permit()
    {
        using NonceRateLimiter limiter = new(Options(nonce: 1), _clock, NullLogger<NonceRateLimiter>.Instance);

        await Assert.ThrowsAsync<OperationCanceledException>(
            () => limiter.RefusalAsync(Address, new CancellationToken(canceled: true)).AsTask());
        Assert.Null(await limiter.RefusalAsync(Address, TestContext.Current.CancellationToken));
    }

    [Fact]
    public void The_permit_form_says_exactly_how_long_is_left_in_a_spent_window()
    {
        RateLimitingOptions options = new() { NewOrderIdentifiers = new() { PermitLimit = 2, Window = s_hour } };
        using NewOrderIdentifierRateLimiter limiter = new(new ReloadableOptions(options), _clock, NullLogger<NewOrderIdentifierRateLimiter>.Instance);

        bool granted = limiter.TryAcquire(Address, 2, out TimeSpan none);
        _clock.Advance(TimeSpan.FromMinutes(17));
        bool refused = limiter.TryAcquire(Address, 1, out TimeSpan timeLeft);

        Assert.True(granted);
        Assert.Equal(TimeSpan.Zero, none);
        Assert.False(refused);
        Assert.Equal(TimeSpan.FromMinutes(43), timeLeft);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-5)]
    public void The_permit_form_refuses_a_permit_count_below_one_and_credits_nothing(int permitCount)
    {
        RateLimitingOptions options = new() { NewOrderIdentifiers = new() { PermitLimit = 1, Window = s_hour } };
        using NewOrderIdentifierRateLimiter limiter = new(new ReloadableOptions(options), _clock, NullLogger<NewOrderIdentifierRateLimiter>.Instance);
        limiter.TryAcquire(Address, 1, out _);

        Assert.Throws<ArgumentOutOfRangeException>(() => limiter.TryAcquire(Address, permitCount, out _));
        Assert.False(limiter.TryAcquire(Address, 1, out _));
    }

    [Fact]
    public void A_failed_Validation_spends_the_window_of_its_Account_and_Identifier_and_the_refusal_names_the_time_left()
    {
        RateLimitingOptions options = new() { FailedValidation = new() { PermitLimit = 1, Window = s_hour } };
        using FailedValidationRateLimiter limiter = new(new ReloadableOptions(options), _clock, NullLogger<FailedValidationRateLimiter>.Instance);
        Identifier failing = new(IdentifierType.Dns, "www.example.test");
        Identifier other = new(IdentifierType.Dns, "mail.example.test");

        Assert.Null(limiter.RefusedAmong("account", [other, failing], out TimeSpan before));
        limiter.Count("account", failing);
        _clock.Advance(TimeSpan.FromMinutes(25));

        Assert.Equal(failing, limiter.RefusedAmong("account", [other, failing], out TimeSpan timeLeft));
        Assert.Null(limiter.RefusedAmong("other account", [failing], out _));
        Assert.Equal(TimeSpan.Zero, before);
        Assert.Equal(TimeSpan.FromMinutes(35), timeLeft);
    }

    [Fact]
    public void Asking_about_failed_Validations_without_Identifiers_is_refused_by_name()
    {
        RateLimitingOptions options = new() { FailedValidation = new() { PermitLimit = 1, Window = s_hour } };
        using FailedValidationRateLimiter limiter = new(new ReloadableOptions(options), _clock, NullLogger<FailedValidationRateLimiter>.Instance);

        ArgumentNullException refusal = Assert.Throws<ArgumentNullException>(() => limiter.RefusedAmong("account", null!, out _));

        Assert.Equal("identifiers", refusal.ParamName);
    }

    [Fact]
    public async Task A_reload_reaches_the_open_window_with_the_new_limit_and_length_and_resets_nothing()
    {
        ReloadableOptions options = new(new RateLimitingOptions { Nonce = new() { PermitLimit = 1, Window = s_hour } });
        using NonceRateLimiter limiter = new(options, _clock, NullLogger<NonceRateLimiter>.Instance);
        await limiter.RefusalAsync(Address, TestContext.Current.CancellationToken);
        _clock.Advance(TimeSpan.FromMinutes(5));

        options.Reload(new RateLimitingOptions { Nonce = new() { PermitLimit = 2, Window = TimeSpan.FromMinutes(10) } });
        AcmeProblem? first = await limiter.RefusalAsync(Address, TestContext.Current.CancellationToken);
        AcmeProblem? second = await limiter.RefusalAsync(Address, TestContext.Current.CancellationToken);
        _clock.Advance(TimeSpan.FromMinutes(3));
        AcmeProblem? third = await limiter.RefusalAsync(Address, TestContext.Current.CancellationToken);

        // The window opened before the reload took one permit and has two left of the ten minutes it
        // now lasts; the reload added the one permit the new limit has more, and no fresh window.
        Assert.Null(first);
        Assert.NotNull(second);
        Assert.Equal(TimeSpan.FromMinutes(5), second.RetryAfter);
        Assert.NotNull(third);
        Assert.Equal(TimeSpan.FromMinutes(2), third.RetryAfter);
        Assert.Equal(2, limiter.PermitLimit);
        Assert.Equal(TimeSpan.FromMinutes(10), limiter.Window);
    }

    [Fact]
    public async Task A_reload_that_changes_nothing_in_a_limit_leaves_its_windows_their_counts_and_time_left()
    {
        ReloadableOptions options = Options(nonce: 2);
        using NonceRateLimiter limiter = new(options, _clock, NullLogger<NonceRateLimiter>.Instance);
        await limiter.RefusalAsync(Address, TestContext.Current.CancellationToken);
        await limiter.RefusalAsync("192.0.2.2", TestContext.Current.CancellationToken);
        await limiter.RefusalAsync("192.0.2.2", TestContext.Current.CancellationToken);
        _clock.Advance(TimeSpan.FromMinutes(20));

        // Another limit changes; this one is read afresh with the same values.
        RateLimitingOptions reloaded = Options(nonce: 2).CurrentValue;
        reloaded.NewOrder.PermitLimit = 1;
        options.Reload(reloaded);
        AcmeProblem? lastPermit = await limiter.RefusalAsync(Address, TestContext.Current.CancellationToken);
        AcmeProblem? spent = await limiter.RefusalAsync(Address, TestContext.Current.CancellationToken);
        AcmeProblem? other = await limiter.RefusalAsync("192.0.2.2", TestContext.Current.CancellationToken);

        Assert.Null(lastPermit);
        Assert.NotNull(spent);
        Assert.Equal(TimeSpan.FromMinutes(40), spent.RetryAfter);
        Assert.NotNull(other);
        Assert.Equal(TimeSpan.FromMinutes(40), other.RetryAfter);
    }

    [Fact]
    public async Task A_reload_that_lowers_the_limit_refuses_a_client_already_over_it_at_once_with_the_time_left_unchanged()
    {
        ReloadableOptions options = Options(nonce: 5);
        using NonceRateLimiter limiter = new(options, _clock, NullLogger<NonceRateLimiter>.Instance);

        for (int request = 0; request < 3; request++)
        {
            await limiter.RefusalAsync(Address, TestContext.Current.CancellationToken);
        }

        _clock.Advance(TimeSpan.FromMinutes(25));

        options.Reload(Options(nonce: 2).CurrentValue);
        AcmeProblem? refused = await limiter.RefusalAsync(Address, TestContext.Current.CancellationToken);

        Assert.NotNull(refused);
        Assert.Equal(TimeSpan.FromMinutes(35), refused.RetryAfter);
    }

    [Fact]
    public async Task Work_that_does_not_fail_spends_no_permit()
    {
        using VerificationFailureRateLimiter limiter = new(Options(failures: 1), _clock, NullLogger<VerificationFailureRateLimiter>.Instance);

        for (int attempt = 0; attempt < 3; attempt++)
        {
            FailureLimitOutcome<bool> outcome = await limiter.CountFailureAsync(
                Address,
                _ => Task.FromResult(true),
                succeeded => !succeeded,
                TestContext.Current.CancellationToken);

            Assert.False(outcome.IsRefused);
            Assert.True(outcome.Result);
        }

        FailureLimitOutcome<bool> failed = await limiter.CountFailureAsync(
            Address,
            _ => Task.FromResult(false),
            succeeded => !succeeded,
            TestContext.Current.CancellationToken);

        Assert.False(failed.IsRefused);
        Assert.False(failed.Result);
    }

    [Fact]
    public async Task Once_the_failures_have_spent_the_window_the_work_is_not_done_and_the_time_left_is_asked_for()
    {
        using VerificationFailureRateLimiter limiter = new(Options(failures: 1), _clock, NullLogger<VerificationFailureRateLimiter>.Instance);
        await limiter.CountFailureAsync(Address, _ => Task.FromResult(false), succeeded => !succeeded, TestContext.Current.CancellationToken);
        _clock.Advance(TimeSpan.FromMinutes(10));
        int done = 0;

        FailureLimitOutcome<bool> outcome = await limiter.CountFailureAsync(
            Address,
            _ =>
            {
                done++;
                return Task.FromResult(true);
            },
            succeeded => !succeeded,
            TestContext.Current.CancellationToken);

        Assert.Equal(0, done);
        Assert.True(outcome.IsRefused);
        Assert.Equal(AcmeProblemTypes.RateLimited, outcome.Refusal.Type);
        Assert.Equal(TimeSpan.FromMinutes(50), outcome.Refusal.RetryAfter);
        Assert.Equal(
            "Too many requests from this address; retry after 3000 seconds. This limit applies per ACME Server node.",
            outcome.Refusal.Detail);
    }

    [Fact]
    public async Task The_look_before_the_work_and_the_take_after_it_refuse_with_the_same_time_left_for_the_verification_failure_limit()
    {
        using VerificationFailureRateLimiter limiter = new(Options(failures: 2), _clock, NullLogger<VerificationFailureRateLimiter>.Instance);

        await AssertBothLooksAnswerTheTimeLeftAsync(limiter);
    }

    [Fact]
    public async Task The_look_before_the_lookup_and_the_take_after_it_refuse_with_the_same_time_left_for_the_revocation_refusal_limit()
    {
        using RevocationRefusalRateLimiter limiter = new(Options(revocationRefusals: 2), _clock, NullLogger<RevocationRefusalRateLimiter>.Instance);

        await AssertBothLooksAnswerTheTimeLeftAsync(limiter);
    }

    [Fact]
    public async Task The_work_and_what_counts_as_its_failure_are_required()
    {
        using VerificationFailureRateLimiter limiter = new(Options(failures: 1), _clock, NullLogger<VerificationFailureRateLimiter>.Instance);

        await Assert.ThrowsAsync<ArgumentNullException>(() => limiter.CountFailureAsync<bool>(
            Address,
            null!,
            succeeded => !succeeded,
            TestContext.Current.CancellationToken));
        await Assert.ThrowsAsync<ArgumentNullException>(() => limiter.CountFailureAsync(
            Address,
            _ => Task.FromResult(false),
            null!,
            TestContext.Current.CancellationToken));
    }

    /// <summary>
    /// On a window of two: a failure opens the window and takes one permit; twenty minutes later two
    /// failures in flight together both find the window open before their work, and only one of
    /// them gets the last permit, the other refused after its work with the forty minutes left. A
    /// third request at that instant is refused by the look before its work, and told the same.
    /// </summary>
    private async Task AssertBothLooksAnswerTheTimeLeftAsync(FailureRateLimiter limiter)
    {
        await limiter.CountFailureAsync(Address, _ => Task.FromResult(false), succeeded => !succeeded, TestContext.Current.CancellationToken);
        _clock.Advance(TimeSpan.FromMinutes(20));
        TaskCompletionSource<bool> release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        int started = 0;
        TaskCompletionSource bothStarted = new(TaskCreationOptions.RunContinuationsAsynchronously);

        Task<bool> Work(CancellationToken cancellationToken)
        {
            if (Interlocked.Increment(ref started) == 2)
            {
                bothStarted.SetResult();
            }

            return release.Task;
        }

        Task<FailureLimitOutcome<bool>> first = limiter.CountFailureAsync(Address, Work, succeeded => !succeeded, TestContext.Current.CancellationToken);
        Task<FailureLimitOutcome<bool>> second = limiter.CountFailureAsync(Address, Work, succeeded => !succeeded, TestContext.Current.CancellationToken);
        await bothStarted.Task;
        release.SetResult(false);
        FailureLimitOutcome<bool>[] outcomes = await Task.WhenAll(first, second);
        int done = 0;
        FailureLimitOutcome<bool> looked = await limiter.CountFailureAsync(
            Address,
            _ =>
            {
                done++;
                return Task.FromResult(false);
            },
            succeeded => !succeeded,
            TestContext.Current.CancellationToken);

        FailureLimitOutcome<bool> answered = Assert.Single(outcomes, outcome => !outcome.IsRefused);
        FailureLimitOutcome<bool> taken = Assert.Single(outcomes, outcome => outcome.IsRefused);
        Assert.False(answered.Result);
        Assert.Equal(AcmeProblemTypes.RateLimited, taken.Refusal!.Type);
        Assert.Equal(StatusCodes.Status429TooManyRequests, taken.Refusal.Status);
        Assert.Equal(TimeSpan.FromMinutes(40), taken.Refusal.RetryAfter);
        Assert.Equal(
            "Too many requests from this address; retry after 2400 seconds. This limit applies per ACME Server node.",
            taken.Refusal.Detail);
        Assert.Equal(0, done);
        Assert.True(looked.IsRefused);
        Assert.Equal(taken.Refusal.RetryAfter, looked.Refusal.RetryAfter);
        Assert.Equal(taken.Refusal.Detail, looked.Refusal.Detail);
    }

    private static ReloadableOptions Options(int nonce = 1, int failures = 1, int revocationRefusals = 1) => new(new RateLimitingOptions
    {
        Nonce = new() { PermitLimit = nonce, Window = s_hour },
        VerificationFailure = new() { PermitLimit = failures, Window = s_hour },
        RevocationRefusal = new() { PermitLimit = revocationRefusals, Window = s_hour },
    });

    /// <summary>The configuration, reloaded when a test says so, as a reload that passed validation is.</summary>
    private sealed class ReloadableOptions(RateLimitingOptions options) : IOptionsMonitor<RateLimitingOptions>
    {
        private Action<RateLimitingOptions, string?>? _listener;

        public RateLimitingOptions CurrentValue { get; private set; } = options;

        public RateLimitingOptions Get(string? name) => CurrentValue;

        public IDisposable OnChange(Action<RateLimitingOptions, string?> listener)
        {
            _listener = listener;

            return new Unwatched();
        }

        public void Reload(RateLimitingOptions reloaded)
        {
            CurrentValue = reloaded;
            _listener?.Invoke(reloaded, null);
        }

        private sealed class Unwatched : IDisposable
        {
            public void Dispose()
            {
            }
        }
    }
}
