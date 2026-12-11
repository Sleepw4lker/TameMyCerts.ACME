using TameMyCerts.Acme.Domain.BackgroundWork;

namespace TameMyCerts.Acme.Domain.Tests.BackgroundWork;

/// <summary>
/// Runs never overlap and requests are coalesced: at most one run is in progress and one waits
/// behind it, a request made while one waits joins it, the work gets the token of the request that
/// started the run, and each request's token cancels only its own wait.
/// </summary>
public sealed class CoalescedRunsTests : IDisposable
{
    private static readonly TimeSpan s_patience = TimeSpan.FromSeconds(30);

    private readonly Queue<TaskCompletionSource> _releases = new();
    private readonly List<CancellationToken> _tokens = [];
    private readonly List<int> _threads = [];
    private readonly CoalescedRuns _runs;
    private bool _held;

    public CoalescedRunsTests()
    {
        _runs = new CoalescedRuns(Work);
    }

    public void Dispose() => _runs.Dispose();

    private int Runs
    {
        get
        {
            lock (_tokens)
            {
                return _tokens.Count;
            }
        }
    }

    /// <summary>One run: records its token and thread and, while held, waits to be released.</summary>
    private Task Work(CancellationToken cancellationToken)
    {
        lock (_tokens)
        {
            _tokens.Add(cancellationToken);
            _threads.Add(Environment.CurrentManagedThreadId);

            if (!_held)
            {
                return Task.CompletedTask;
            }

            TaskCompletionSource release = new(TaskCreationOptions.RunContinuationsAsynchronously);
            _releases.Enqueue(release);

            return release.Task;
        }
    }

    private void Release()
    {
        lock (_tokens)
        {
            _releases.Dequeue().SetResult();
        }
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
    public async Task A_run_nothing_holds_up_runs_on_the_requesting_thread_and_has_ended_when_the_request_returns()
    {
        Task run = _runs.RunAsync(TestContext.Current.CancellationToken);

        Assert.True(run.IsCompletedSuccessfully);
        Assert.False(_runs.IsRunning);
        Assert.Equal([Environment.CurrentManagedThreadId], _threads);
        await run;
    }

    [Fact]
    public async Task A_run_is_in_progress_until_its_work_ends()
    {
        _held = true;
        Task run = _runs.RunAsync(TestContext.Current.CancellationToken);

        Assert.True(_runs.IsRunning);
        Assert.False(run.IsCompleted);

        Release();
        await run.WaitAsync(s_patience, TestContext.Current.CancellationToken);

        Assert.False(_runs.IsRunning);
    }

    [Fact]
    public async Task Requests_made_while_one_waits_join_it_so_only_one_run_follows_the_one_in_progress()
    {
        _held = true;
        Task first = _runs.RunAsync(TestContext.Current.CancellationToken);
        Task second = _runs.RunAsync(TestContext.Current.CancellationToken);
        Task third = _runs.RunAsync(TestContext.Current.CancellationToken);

        Assert.Equal(1, Runs);
        Assert.False(second.IsCompleted);
        Assert.False(third.IsCompleted);

        Release();
        await first.WaitAsync(s_patience, TestContext.Current.CancellationToken);
        await WaitForAsync(() => Runs is 2);

        Assert.False(second.IsCompleted);
        Assert.False(third.IsCompleted);

        Release();
        await Task.WhenAll(second, third).WaitAsync(s_patience, TestContext.Current.CancellationToken);

        Assert.Equal(2, Runs);
    }

    [Fact]
    public async Task A_request_made_once_the_waiting_run_has_started_waits_in_a_new_one()
    {
        _held = true;
        Task first = _runs.RunAsync(TestContext.Current.CancellationToken);
        Task second = _runs.RunAsync(TestContext.Current.CancellationToken);

        Release();
        await first.WaitAsync(s_patience, TestContext.Current.CancellationToken);
        await WaitForAsync(() => Runs is 2);

        Task third = _runs.RunAsync(TestContext.Current.CancellationToken);

        Release();
        await second.WaitAsync(s_patience, TestContext.Current.CancellationToken);
        await WaitForAsync(() => Runs is 3);

        Assert.False(third.IsCompleted);

        Release();
        await third.WaitAsync(s_patience, TestContext.Current.CancellationToken);

        Assert.Equal(3, Runs);
    }

    [Fact]
    public async Task The_work_gets_the_token_of_the_request_that_started_the_run_and_not_that_of_one_that_joined()
    {
        _held = true;
        using CancellationTokenSource firstStarter = new();
        using CancellationTokenSource secondStarter = new();
        using CancellationTokenSource joiner = new();

        Task first = _runs.RunAsync(firstStarter.Token);
        Task second = _runs.RunAsync(secondStarter.Token);
        Task joined = _runs.RunAsync(joiner.Token);

        Release();
        await first.WaitAsync(s_patience, TestContext.Current.CancellationToken);
        await WaitForAsync(() => Runs is 2);
        Release();
        await Task.WhenAll(second, joined).WaitAsync(s_patience, TestContext.Current.CancellationToken);

        Assert.Equal([firstStarter.Token, secondStarter.Token], _tokens);
    }

    [Fact]
    public async Task A_request_that_joined_a_waiting_run_and_is_cancelled_stops_waiting_and_the_run_still_happens()
    {
        _held = true;
        using CancellationTokenSource joiner = new();
        Task first = _runs.RunAsync(TestContext.Current.CancellationToken);
        Task second = _runs.RunAsync(TestContext.Current.CancellationToken);
        Task joined = _runs.RunAsync(joiner.Token);

        await joiner.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => joined.WaitAsync(s_patience, TestContext.Current.CancellationToken));
        Assert.False(second.IsCompleted);

        Release();
        await first.WaitAsync(s_patience, TestContext.Current.CancellationToken);
        await WaitForAsync(() => Runs is 2);
        Release();
        await second.WaitAsync(s_patience, TestContext.Current.CancellationToken);

        Assert.Equal(2, Runs);
    }

    [Fact]
    public async Task A_request_whose_token_is_cancelled_while_its_run_is_in_progress_stops_waiting_and_the_run_goes_on()
    {
        _held = true;
        using CancellationTokenSource starter = new();
        Task run = _runs.RunAsync(starter.Token);

        await starter.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => run.WaitAsync(s_patience, TestContext.Current.CancellationToken));
        Assert.True(_runs.IsRunning);

        Release();
        await WaitForAsync(() => !_runs.IsRunning);
        _held = false;
        await _runs.RunAsync(TestContext.Current.CancellationToken).WaitAsync(s_patience, TestContext.Current.CancellationToken);

        Assert.Equal(2, Runs);
    }

    [Fact]
    public async Task A_run_whose_work_fails_faults_the_requests_that_waited_for_it_and_lets_the_next_run()
    {
        using CoalescedRuns failing = new(_ => Task.FromException(new InvalidOperationException("broken")));

        InvalidOperationException failure = await Assert.ThrowsAsync<InvalidOperationException>(() => failing.RunAsync(TestContext.Current.CancellationToken));

        Assert.Equal("broken", failure.Message);
        Assert.False(failing.IsRunning);
        await Assert.ThrowsAsync<InvalidOperationException>(() => failing.RunAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_run_does_not_end_on_the_requesting_synchronization_context()
    {
        _held = true;
        HeldContext context = new();
        SynchronizationContext? previous = SynchronizationContext.Current;
        Task run;

        SynchronizationContext.SetSynchronizationContext(context);

        try
        {
            run = _runs.RunAsync(TestContext.Current.CancellationToken);
        }
        finally
        {
            SynchronizationContext.SetSynchronizationContext(previous);
        }

        Release();
        await run.WaitAsync(s_patience, TestContext.Current.CancellationToken);

        Assert.False(_runs.IsRunning);
        Assert.Equal(0, context.Posted);
    }

    /// <summary>A synchronization context that keeps what is posted to it and never runs it.</summary>
    private sealed class HeldContext : SynchronizationContext
    {
        private int _posted;

        public int Posted => Volatile.Read(ref _posted);

        public override void Post(SendOrPostCallback d, object? state) => Interlocked.Increment(ref _posted);
    }
}
