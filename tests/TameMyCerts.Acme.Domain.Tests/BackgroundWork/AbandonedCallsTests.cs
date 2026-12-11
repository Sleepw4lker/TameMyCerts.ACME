using System.Globalization;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain.BackgroundWork;

namespace TameMyCerts.Acme.Domain.Tests.BackgroundWork;

/// <summary>
/// A call that cannot be cancelled is waited for no longer than its deadline. One that misses it is
/// abandoned: left to finish on its own, remembered for its target until it returns, and reported
/// once when it does; until then no second call goes to that target.
/// </summary>
public sealed class AbandonedCallsTests
{
    private const string Target = "Connect-Only:CONTOSO-ISSUING-CA";
    private const string OtherTarget = "Connect-Only:FABRIKAM-ISSUING-CA";

    private static readonly DateTimeOffset s_start = new(2026, 12, 8, 12, 0, 0, TimeSpan.Zero);
    private static readonly TimeSpan s_deadline = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan s_patience = TimeSpan.FromSeconds(30);

    private readonly FakeTimeProvider _clock = new(s_start);
    private readonly AbandonedCalls _calls;
    private readonly List<(TimeSpan Elapsed, TimeSpan Late)> _returnedLate = [];
    private int _callsMade;

    public AbandonedCallsTests()
    {
        _calls = new AbandonedCalls(s_deadline, _clock);
    }

    private static string Expired(DateTimeOffset since) => string.Create(CultureInfo.InvariantCulture, $"waiting since {since:O}");

    private void ReturnedLate(TimeSpan elapsed, TimeSpan late)
    {
        lock (_returnedLate)
        {
            _returnedLate.Add((elapsed, late));
        }
    }

    private List<(TimeSpan Elapsed, TimeSpan Late)> LateReturns()
    {
        lock (_returnedLate)
        {
            return [.. _returnedLate];
        }
    }

    private Task<int> CallAsync(string target, DateTimeOffset startedAt, Func<Task<int>> call) =>
        _calls.CallAsync(
            target,
            startedAt,
            () =>
            {
                Interlocked.Increment(ref _callsMade);

                return call();
            },
            Expired,
            ReturnedLate,
            TestContext.Current.CancellationToken);

    /// <summary>Makes a call to <paramref name="target"/> that hangs on <paramref name="release"/> and lets it miss its deadline.</summary>
    private async Task AbandonAsync(string target, Task<int> release)
    {
        Task<int> call = CallAsync(target, _clock.GetUtcNow(), () => release);
        _clock.Advance(s_deadline);

        await Assert.ThrowsAsync<TimeoutException>(() => call.WaitAsync(s_patience, TestContext.Current.CancellationToken));
    }

    private static async Task WaitForAsync(Func<bool> condition)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeout.CancelAfter(s_patience);

        while (!condition())
        {
            await Task.Delay(10, timeout.Token);
        }
    }

    [Fact]
    public async Task A_call_that_answers_within_its_deadline_returns_its_answer_and_leaves_nothing_outstanding()
    {
        int first = await CallAsync(Target, s_start, () => Task.FromResult(1));
        int second = await CallAsync(Target, s_start, () => Task.FromResult(2));

        Assert.Equal(1, first);
        Assert.Equal(2, second);
        Assert.Equal(2, _callsMade);
        Assert.Empty(LateReturns());
    }

    [Fact]
    public async Task A_call_answering_just_before_its_deadline_is_not_abandoned()
    {
        TaskCompletionSource<int> release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        Task<int> call = CallAsync(Target, s_start, () => release.Task);
        _clock.Advance(s_deadline - TimeSpan.FromTicks(1));

        release.SetResult(7);

        Assert.Equal(7, await call.WaitAsync(s_patience, TestContext.Current.CancellationToken));
        Assert.Equal(8, await CallAsync(Target, s_start, () => Task.FromResult(8)));
        Assert.Equal(2, _callsMade);
    }

    [Fact]
    public async Task A_call_that_misses_its_deadline_throws_a_timeout_naming_the_start_time_the_caller_gave()
    {
        DateTimeOffset startedAt = s_start - TimeSpan.FromMinutes(3);
        TaskCompletionSource<int> never = new();
        Task<int> call = CallAsync(Target, startedAt, () => never.Task);

        _clock.Advance(s_deadline);

        TimeoutException timeout = await Assert.ThrowsAsync<TimeoutException>(() => call.WaitAsync(s_patience, TestContext.Current.CancellationToken));
        Assert.Equal(Expired(startedAt), timeout.Message);
        Assert.Empty(LateReturns());
    }

    [Fact]
    public async Task A_call_to_a_target_whose_abandoned_call_is_outstanding_is_not_made_and_names_when_that_one_started()
    {
        TaskCompletionSource<int> never = new();
        await AbandonAsync(Target, never.Task);
        _clock.Advance(TimeSpan.FromMinutes(5));

        Task<int> second = CallAsync(Target, _clock.GetUtcNow(), () => Task.FromResult(2));

        Assert.True(second.IsFaulted);
        TimeoutException timeout = await Assert.ThrowsAsync<TimeoutException>(() => second);
        Assert.Equal(Expired(s_start), timeout.Message);
        Assert.Equal(1, _callsMade);
    }

    [Fact]
    public async Task Targets_are_told_apart_ignoring_case()
    {
        TaskCompletionSource<int> never = new();
        await AbandonAsync(Target, never.Task);

        await Assert.ThrowsAsync<TimeoutException>(() => CallAsync("connect-only:contoso-issuing-ca", s_start, () => Task.FromResult(2)));
        int other = await CallAsync(OtherTarget, s_start, () => Task.FromResult(3));

        Assert.Equal(3, other);
        Assert.Equal(2, _callsMade);
    }

    [Fact]
    public async Task An_abandoned_call_that_returns_is_reported_once_with_how_long_it_took_and_how_late_it_was_and_the_target_is_called_afresh()
    {
        TaskCompletionSource<int> release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        await AbandonAsync(Target, release.Task);
        _clock.Advance(TimeSpan.FromMinutes(4));

        release.SetResult(1);
        await WaitForAsync(() => LateReturns().Count > 0);

        Assert.Equal([(TimeSpan.FromMinutes(5), TimeSpan.FromMinutes(4))], LateReturns());
        Assert.Equal(2, await CallAsync(Target, _clock.GetUtcNow(), () => Task.FromResult(2)));
        Assert.Single(LateReturns());
    }

    [Fact]
    public async Task An_abandoned_call_that_fails_when_it_returns_is_reported_and_forgotten_the_same_way()
    {
        TaskCompletionSource<int> release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        await AbandonAsync(Target, release.Task);
        _clock.Advance(TimeSpan.FromSeconds(30));

        release.SetException(new InvalidOperationException("The server is unavailable."));
        await WaitForAsync(() => LateReturns().Count > 0);

        Assert.Equal([(TimeSpan.FromSeconds(90), TimeSpan.FromSeconds(30))], LateReturns());
        Assert.Equal(2, await CallAsync(Target, _clock.GetUtcNow(), () => Task.FromResult(2)));
    }

    [Fact]
    public async Task A_call_that_returns_as_it_is_abandoned_is_still_forgotten()
    {
        // The call returns from within the abandonment itself, after the deadline has passed and
        // before the caller hears of it: the Abandoned Call must be remembered before anything
        // waits on its return, or its return would find nothing to forget and the target would
        // stay refused for good.
        TaskCompletionSource<int> release = new();
        Task<int> call = _calls.CallAsync(
            Target,
            s_start,
            () => release.Task,
            since =>
            {
                release.TrySetResult(1);

                return Expired(since);
            },
            ReturnedLate,
            TestContext.Current.CancellationToken);

        _clock.Advance(s_deadline);

        await Assert.ThrowsAsync<TimeoutException>(() => call.WaitAsync(s_patience, TestContext.Current.CancellationToken));
        await WaitForAsync(() => LateReturns().Count > 0);
        Assert.Equal([(s_deadline, TimeSpan.Zero)], LateReturns());
        Assert.Equal(2, await CallAsync(Target, s_start, () => Task.FromResult(2)));
    }

    [Fact]
    public async Task A_timeout_the_call_throws_by_itself_is_its_own_failure_and_abandons_nothing()
    {
        TimeoutException own = new("The LDAP server did not answer.");

        TimeoutException thrown = await Assert.ThrowsAsync<TimeoutException>(() => CallAsync(Target, s_start, () => Task.FromException<int>(own)));

        Assert.Same(own, thrown);
        Assert.Equal(2, await CallAsync(Target, s_start, () => Task.FromResult(2)));
        Assert.Empty(LateReturns());
    }

    [Fact]
    public async Task A_cancelled_wait_abandons_nothing()
    {
        using CancellationTokenSource cancellation = new();
        TaskCompletionSource<int> never = new();
        Task<int> call = _calls.CallAsync(Target, s_start, () => never.Task, Expired, ReturnedLate, cancellation.Token);

        await cancellation.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => call);
        Assert.Equal(2, await CallAsync(Target, s_start, () => Task.FromResult(2)));
    }

    [Fact]
    public async Task A_missing_call_or_message_is_refused()
    {
        await Assert.ThrowsAsync<ArgumentNullException>(() => _calls.CallAsync<int>(Target, s_start, null!, Expired, ReturnedLate, TestContext.Current.CancellationToken));
        await Assert.ThrowsAsync<ArgumentNullException>(() => _calls.CallAsync(Target, s_start, () => Task.FromResult(1), null!, ReturnedLate, TestContext.Current.CancellationToken));
    }
}
