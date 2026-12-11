namespace TameMyCerts.Acme.Installer.CustomActions;

/// <summary>What <see cref="ApplicationPoolStop.Run"/> did, and what the installation log is told.</summary>
public sealed class ApplicationPoolStopOutcome
{
    /// <summary>Records what the stop did.</summary>
    /// <param name="stopped">Whether this run stopped the application pool.</param>
    /// <param name="log">The lines for the installation log.</param>
    public ApplicationPoolStopOutcome(bool stopped, IReadOnlyList<string> log)
    {
        Stopped = stopped;
        Log = log;
    }

    /// <summary>
    /// Whether this run stopped the application pool, which is what has the installation start it
    /// again if it ends before its script runs. A pool that was already stopped, or that could not
    /// be stopped, was not stopped by this run.
    /// </summary>
    public bool Stopped { get; }

    /// <summary>The lines for the installation log.</summary>
    public IReadOnlyList<string> Log { get; }
}
