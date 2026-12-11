namespace TameMyCerts.Acme.Domain.BackgroundWork;

/// <summary>What an <see cref="IBackgroundWorkUnit"/> did in a cycle it did not fail in.</summary>
/// <remarks>
/// A unit that keeps a schedule of its own (the hourly Diagnostic Log sweep, the discovery
/// refresh, the probes) is called every cycle and works only on some. It says which, so that
/// <see cref="WorkUnitHealth"/> counts its attempts rather than the cycles it sat out.
/// </remarks>
public enum BackgroundWorkUnitRun
{
    /// <summary>The unit did its work, and it succeeded.</summary>
    Ran,

    /// <summary>The unit was not due this cycle and did nothing.</summary>
    NotDue,
}
