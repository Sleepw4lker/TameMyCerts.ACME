using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Domain.Tests.Issuance;

/// <summary>
/// Four calls in flight to one Certification Authority, the rest waiting on an asynchronous gate
/// for at most ten seconds and holding no thread while they do (ADR 0061).
/// </summary>
public sealed class CertificationAuthorityCallLimitTests
{
    private const string Contoso = "ca.example.test\\CONTOSO-ISSUING-CA";
    private const string Fabrikam = "ca.example.test\\FABRIKAM-ISSUING-CA";

    private static readonly TimeSpan s_patience = TimeSpan.FromSeconds(30);

    private readonly FakeTimeProvider _clock = new();

    private CertificationAuthorityCallLimit Limit() => new(_clock);

    private static async Task<List<IDisposable>> TakeAsync(CertificationAuthorityCallLimit limit, string configurationString, int count)
    {
        List<IDisposable> places = [];

        for (int place = 0; place < count; place++)
        {
            places.Add(await limit.EnterAsync(configurationString, TestContext.Current.CancellationToken));
        }

        return places;
    }

    [Fact]
    public async Task At_most_four_callers_reach_a_blocking_call_and_the_rest_wait_without_a_thread()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        CertificationAuthorityCallLimit limit = Limit();
        TaskCompletionSource release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        SemaphoreSlim reached = new(0);
        SemaphoreSlim asked = new(0);
        int inFlight = 0;
        int mostInFlight = 0;
        int waitedAsynchronously = 0;

        async Task<bool> CallAsync()
        {
            Task<IDisposable> entering = limit.EnterAsync(Contoso, cancellation);

            // A waiter is a task that has not completed, not a thread parked on a semaphore: the
            // call returns to its caller at once either way.
            if (!entering.IsCompleted)
            {
                Interlocked.Increment(ref waitedAsynchronously);
            }

            asked.Release();

            using IDisposable place = await entering;
            int now = Interlocked.Increment(ref inFlight);
            int seen;

            do
            {
                seen = Volatile.Read(ref mostInFlight);
            }
            while (now > seen && Interlocked.CompareExchange(ref mostInFlight, now, seen) != seen);

            reached.Release();
            await release.Task;
            Interlocked.Decrement(ref inFlight);

            return true;
        }

        List<Task<bool>> callers = [.. Enumerable.Range(0, 20).Select(_ => Task.Run(CallAsync, cancellation))];

        // Every caller has asked for a place and seen whether it had to wait, and four have one:
        // signals, not a pause, so a busy machine that starts the callers late only makes the test
        // wait longer (#1423). No place is given back before release, so nothing changes after this.
        for (int caller = 0; caller < callers.Count; caller++)
        {
            Assert.True(await asked.WaitAsync(s_patience, cancellation), "Not every caller asked for a place in time.");
        }

        for (int place = 0; place < CertificationAuthorityCallLimit.MaximumConcurrentCalls; place++)
        {
            Assert.True(await reached.WaitAsync(s_patience, cancellation), "Fewer than four callers reached the call in time.");
        }

        Assert.Equal(CertificationAuthorityCallLimit.MaximumConcurrentCalls, Volatile.Read(ref inFlight));
        Assert.Equal(20 - CertificationAuthorityCallLimit.MaximumConcurrentCalls, Volatile.Read(ref waitedAsynchronously));

        release.SetResult();
        await Task.WhenAll(callers).WaitAsync(s_patience, cancellation);

        Assert.Equal(CertificationAuthorityCallLimit.MaximumConcurrentCalls, Volatile.Read(ref mostInFlight));
    }

    [Fact]
    public async Task A_place_given_back_goes_to_a_waiting_caller()
    {
        CertificationAuthorityCallLimit limit = Limit();
        List<IDisposable> places = await TakeAsync(limit, Contoso, CertificationAuthorityCallLimit.MaximumConcurrentCalls);
        Task<IDisposable> waiting = limit.EnterAsync(Contoso, TestContext.Current.CancellationToken);

        Assert.False(waiting.IsCompleted);

        places[0].Dispose();

        (await waiting.WaitAsync(s_patience, TestContext.Current.CancellationToken)).Dispose();
    }

    [Fact]
    public async Task A_caller_with_no_place_free_after_ten_seconds_is_told_the_Certification_Authority_is_busy()
    {
        CertificationAuthorityCallLimit limit = Limit();
        await TakeAsync(limit, Contoso, CertificationAuthorityCallLimit.MaximumConcurrentCalls);
        Task<IDisposable> waiting = limit.EnterAsync(Contoso, TestContext.Current.CancellationToken);

        _clock.Advance(CertificationAuthorityCallLimit.MaximumWait - TimeSpan.FromMilliseconds(1));
        Assert.False(waiting.IsCompleted);
        _clock.Advance(TimeSpan.FromMilliseconds(1));

        CertificationAuthorityBusyException busy = await Assert.ThrowsAsync<CertificationAuthorityBusyException>(
            () => waiting.WaitAsync(s_patience, TestContext.Current.CancellationToken));
        Assert.Equal(
            $"No call to Certification Authority '{Contoso}' became free within 10 seconds; 4 are in flight.",
            busy.Message);
    }

    [Fact]
    public async Task A_caller_that_gave_up_is_never_handed_a_place_later()
    {
        CertificationAuthorityCallLimit limit = Limit();
        List<IDisposable> places = await TakeAsync(limit, Contoso, CertificationAuthorityCallLimit.MaximumConcurrentCalls);
        Task<IDisposable> abandoned = limit.EnterAsync(Contoso, TestContext.Current.CancellationToken);
        _clock.Advance(CertificationAuthorityCallLimit.MaximumWait);
        await Assert.ThrowsAsync<CertificationAuthorityBusyException>(() => abandoned.WaitAsync(s_patience, TestContext.Current.CancellationToken));

        places.ForEach(place => place.Dispose());

        // All four are free again: had the abandoned caller kept its place in the queue, one would be
        // gone. A free place is taken at once, so a place that is not free shows as a wait that has not ended.
        for (int place = 0; place < CertificationAuthorityCallLimit.MaximumConcurrentCalls; place++)
        {
            Task<IDisposable> entering = limit.EnterAsync(Contoso, TestContext.Current.CancellationToken);
            Assert.True(entering.IsCompletedSuccessfully, $"Place {place + 1} was not free: the abandoned caller kept it.");
        }
    }

    [Fact]
    public async Task A_caller_that_is_cancelled_while_waiting_is_cancelled_and_not_told_the_Certification_Authority_is_busy()
    {
        CertificationAuthorityCallLimit limit = Limit();
        await TakeAsync(limit, Contoso, CertificationAuthorityCallLimit.MaximumConcurrentCalls);
        using CancellationTokenSource cancellation = new();
        Task<IDisposable> waiting = limit.EnterAsync(Contoso, cancellation.Token);

        await cancellation.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiting);
    }

    [Fact]
    public async Task A_caller_that_gives_up_as_the_wait_runs_out_is_cancelled_and_not_told_the_Certification_Authority_is_busy()
    {
        // The caller's own deadline and the ten seconds end at the same moment: the caller gave up,
        // so the Certification Authority being busy is no news to it.
        CertificationAuthorityCallLimit limit = Limit();
        await TakeAsync(limit, Contoso, CertificationAuthorityCallLimit.MaximumConcurrentCalls);
        using CancellationTokenSource cancellation = new(CertificationAuthorityCallLimit.MaximumWait, _clock);
        Task<IDisposable> waiting = limit.EnterAsync(Contoso, cancellation.Token);

        _clock.Advance(CertificationAuthorityCallLimit.MaximumWait);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiting.WaitAsync(s_patience, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Each_Certification_Authority_has_places_of_its_own_whatever_the_case_of_its_name()
    {
        CertificationAuthorityCallLimit limit = Limit();
        await TakeAsync(limit, Contoso, CertificationAuthorityCallLimit.MaximumConcurrentCalls);

        (await limit.EnterAsync(Fabrikam, TestContext.Current.CancellationToken)).Dispose();
        Task<IDisposable> same = limit.EnterAsync(Contoso.ToUpperInvariant(), TestContext.Current.CancellationToken);

        Assert.False(same.IsCompleted);
    }

    [Fact]
    public async Task Each_call_in_flight_is_listed_with_when_it_took_its_place_until_it_gives_the_place_back()
    {
        CertificationAuthorityCallLimit limit = Limit();
        DateTimeOffset first = _clock.GetUtcNow();
        IDisposable contoso = await limit.EnterAsync(Contoso, TestContext.Current.CancellationToken);
        _clock.Advance(TimeSpan.FromMinutes(1));
        IDisposable again = await limit.EnterAsync(Contoso, TestContext.Current.CancellationToken);
        IDisposable fabrikam = await limit.EnterAsync(Fabrikam, TestContext.Current.CancellationToken);

        Assert.Equal(
            [(Contoso, first), (Contoso, first.AddMinutes(1)), (Fabrikam, first.AddMinutes(1))],
            limit.CallsInFlight().Select(call => (call.ConfigurationString, call.StartedAt)));

        contoso.Dispose();
        fabrikam.Dispose();

        CallInFlight remaining = Assert.Single(limit.CallsInFlight());
        Assert.Equal(first.AddMinutes(1), remaining.StartedAt);
        again.Dispose();
        Assert.Empty(limit.CallsInFlight());
    }

    [Fact]
    public async Task Two_calls_taken_at_the_same_moment_are_listed_as_two_and_end_one_at_a_time()
    {
        CertificationAuthorityCallLimit limit = Limit();
        IDisposable one = await limit.EnterAsync(Contoso, TestContext.Current.CancellationToken);
        IDisposable two = await limit.EnterAsync(Contoso, TestContext.Current.CancellationToken);

        one.Dispose();

        Assert.Single(limit.CallsInFlight());
        two.Dispose();
        Assert.Empty(limit.CallsInFlight());
    }
}
