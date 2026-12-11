namespace TameMyCerts.Acme.Domain.BackgroundWork;

/// <summary>
/// Runs a piece of work on request so that runs never overlap and requests are coalesced: at most
/// one run is in progress and at most one waits behind it, and a request made while one is waiting
/// joins it rather than queueing another.
/// </summary>
/// <remarks>
/// <para>
/// What the configuration checks run whenever their settings are reloaded: one save of a settings
/// file can signal a reload more than once, and the reloads of a busy editing session should not
/// each queue a run.
/// </para>
/// <para>
/// A run gets the token of the request that started it, and only that one: a request that joins a
/// waiting run cancels nothing but its own wait. A run that nothing holds up runs on the requesting
/// thread and has ended when <see cref="RunAsync"/> returns.
/// </para>
/// </remarks>
/// <param name="work">The work of one run, given the token of the request that started it.</param>
public sealed class CoalescedRuns(Func<CancellationToken, Task> work) : IDisposable
{
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly Lock _lock = new();
    private Task? _waiting;

    /// <summary>Whether a run is in progress now.</summary>
    public bool IsRunning => _gate.CurrentCount is 0;

    /// <summary>
    /// Requests a run. Waits for a run already in progress, and joins the run already waiting behind
    /// it rather than queueing another; the task ends when the run it started or joined has ended,
    /// and faults as that run did. <paramref name="cancellationToken"/> cancels this request's wait;
    /// the work is given it only when this request started the run.
    /// </summary>
    public Task RunAsync(CancellationToken cancellationToken)
    {
        Task<Task>? starting = null;
        Task run;

        lock (_lock)
        {
            if (_waiting is null)
            {
                starting = new Task<Task>(() => RunOnceAsync(cancellationToken));
                _waiting = starting.Unwrap();
            }

            run = _waiting;
        }

        // Started outside the lock, and on this thread, so that a run nothing holds up has ended
        // when this returns.
        starting?.RunSynchronously(TaskScheduler.Default);

        return run.WaitAsync(cancellationToken);
    }

    /// <inheritdoc/>
    public void Dispose() => _gate.Dispose();

    private async Task RunOnceAsync(CancellationToken cancellationToken)
    {
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        await _gate.WaitAsync(CancellationToken.None).ConfigureAwait(false);

        lock (_lock)
        {
            // Running now: the next request waits behind this run in a new one.
            _waiting = null;
        }

        try
        {
            await work(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }
}
