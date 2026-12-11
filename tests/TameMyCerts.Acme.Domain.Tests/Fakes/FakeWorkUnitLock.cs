using TameMyCerts.Acme.Domain.BackgroundWork;

namespace TameMyCerts.Acme.Domain.Tests.Fakes;

/// <summary>
/// One application lock that every node of a test's farm shares: granted to whoever asks while no
/// one holds it, refused at once otherwise, as <c>sp_getapplock</c> with a timeout of zero is.
/// </summary>
internal sealed class FakeWorkUnitLock : IWorkUnitLock
{
    private readonly Lock _lock = new();
    private readonly HashSet<string> _held = new(StringComparer.Ordinal);
    private readonly List<string> _requested = [];

    /// <summary>Thrown by the next request instead of an answer, as by a database that cannot be reached.</summary>
    public Exception? Failure { get; set; }

    /// <summary>The resources held now.</summary>
    public IReadOnlyCollection<string> Held
    {
        get
        {
            lock (_lock)
            {
                return [.. _held];
            }
        }
    }

    /// <summary>Every resource asked for, granted or not, in order.</summary>
    public IReadOnlyList<string> Requested
    {
        get
        {
            lock (_lock)
            {
                return [.. _requested];
            }
        }
    }

    /// <summary>Has a node outside the test hold the resource.</summary>
    public void HoldElsewhere(string resource)
    {
        lock (_lock)
        {
            _held.Add(resource);
        }
    }

    public Task<IAsyncDisposable?> TryAcquireAsync(string resource, CancellationToken cancellationToken)
    {
        lock (_lock)
        {
            _requested.Add(resource);

            if (Failure is Exception failure)
            {
                return Task.FromException<IAsyncDisposable?>(failure);
            }

            return Task.FromResult<IAsyncDisposable?>(_held.Add(resource) ? new Holding(this, resource) : null);
        }
    }

    private sealed class Holding(FakeWorkUnitLock owner, string resource) : IAsyncDisposable
    {
        public ValueTask DisposeAsync()
        {
            lock (owner._lock)
            {
                owner._held.Remove(resource);
            }

            return ValueTask.CompletedTask;
        }
    }
}
