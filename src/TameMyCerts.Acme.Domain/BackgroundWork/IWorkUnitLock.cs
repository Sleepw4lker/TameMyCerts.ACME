namespace TameMyCerts.Acme.Domain.BackgroundWork;

/// <summary>
/// A lock every node of a farm sees, which one node holds at a time: a port, because only the
/// database the nodes share can hold it. SQL Server answers it with an application lock in a
/// deployment; a fake answers it in tests.
/// </summary>
public interface IWorkUnitLock
{
    /// <summary>
    /// Takes the lock named <paramref name="resource"/> if no node holds it, without waiting.
    /// </summary>
    /// <returns>
    /// The held lock, which lets go when disposed; null when another node holds it now.
    /// </returns>
    Task<IAsyncDisposable?> TryAcquireAsync(string resource, CancellationToken cancellationToken);
}
