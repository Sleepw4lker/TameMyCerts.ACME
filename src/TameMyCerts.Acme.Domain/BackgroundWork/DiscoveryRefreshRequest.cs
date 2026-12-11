namespace TameMyCerts.Acme.Domain.BackgroundWork;

/// <summary>
/// A request that the next discovery cycle refresh discovery, whether or not its interval has
/// passed: what finalization asks for when the Request Agent Certificate discovery resolved can no
/// longer sign, so that a renewed one is picked up at the next tick rather than minutes later.
/// </summary>
/// <remarks>
/// Any number of requests before the refresh takes it are one request, so a burst of failing
/// finalizations reads Active Directory once more, not once each. The refresh itself is the
/// ordinary one, with its deadline and its outage handling; this only makes it due.
/// </remarks>
public sealed class DiscoveryRefreshRequest
{
    private int _requested;

    /// <summary>Asks for a refresh at the next discovery cycle. Asking again before it runs changes nothing.</summary>
    public void Request() => Volatile.Write(ref _requested, 1);

    /// <summary>Whether a refresh was asked for since the last time this was called, clearing the request.</summary>
    public bool TryTake() => Interlocked.Exchange(ref _requested, 0) is 1;
}
