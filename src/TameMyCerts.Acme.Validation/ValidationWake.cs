namespace TameMyCerts.Acme.Validation;

/// <summary>
/// The in-process signal that has the Validation engine look at its queue ahead of its interval: a
/// client has answered a Challenge, and its first attempt is due now; or the retry the engine
/// set its timer for has fallen due.
/// </summary>
/// <remarks>
/// A wake is a flag, not a count. Any number of wakes before the engine next looks are one wake,
/// so a burst of answers costs one look at the queue. It reaches this node's engine only; the other
/// nodes of a farm keep their timers.
/// </remarks>
public sealed class ValidationWake : IDisposable
{
    private readonly SemaphoreSlim _signal = new(0, 1);

    /// <summary>Asks for a look at the queue at once. A wake already waiting absorbs this one.</summary>
    public void Wake()
    {
        try
        {
            _signal.Release();
        }
        catch (SemaphoreFullException)
        {
            // A wake is already waiting; this answer is covered by the look it will start.
        }
    }

    /// <summary>Completes when a wake is waiting, and consumes it.</summary>
    public Task WaitAsync(CancellationToken cancellationToken) => _signal.WaitAsync(cancellationToken);

    /// <inheritdoc/>
    public void Dispose() => _signal.Dispose();
}
