using System.Globalization;

namespace TameMyCerts.Acme.Installer.CustomActions;

/// <summary>
/// Stops the ACME Server's application pool, and waits until its worker processes have exited,
/// before the Windows Installer looks for files in use (issue 1350, ADR 0095).
/// </summary>
/// <remarks>
/// The pool runs continuously (ADR 0030), so its worker always holds the ACME Server's assemblies.
/// The Windows Installer's InstallValidate asks Restart Manager which processes hold the files it
/// will replace or remove: with a user interface it asks the administrator to close the worker, and
/// without one Restart Manager shuts the worker down itself. Stopping the pool first, through IIS,
/// leaves nothing for either to find. appcmd returns once IIS has been asked to stop the pool, and a
/// worker is given up to the pool's shutdown time limit (90 s unless changed) to finish its requests
/// before IIS ends it, so the stop waits for the processes themselves.
/// </remarks>
public static class ApplicationPoolStop
{
    /// <summary>
    /// How long the stop waits for the worker processes: the 90 s IIS gives a worker to shut down
    /// before it ends it, and a margin.
    /// </summary>
    public static readonly TimeSpan WaitLimit = TimeSpan.FromSeconds(120);

    /// <summary>How often the stop looks whether the worker processes are still running.</summary>
    public static readonly TimeSpan PollInterval = TimeSpan.FromMilliseconds(250);

    /// <summary>
    /// Lists the pool's worker processes, stops the pool, and waits for those processes to exit.
    /// </summary>
    /// <param name="applicationPool">The application pool's name.</param>
    /// <param name="host">IIS's command line tool and the process list.</param>
    /// <param name="limit">How long to wait for the worker processes at most.</param>
    /// <returns>
    /// Whether this run stopped the pool, and what happened, for the log. Nothing here fails the
    /// installation: a pool that is not there, is already stopped or cannot be stopped is logged,
    /// and the package's deferred stop and Windows Installer's own check remain behind it.
    /// </returns>
    public static ApplicationPoolStopOutcome Run(string applicationPool, IApplicationPoolHost host, TimeSpan limit)
    {
        if (string.IsNullOrEmpty(applicationPool))
        {
            return new ApplicationPoolStopOutcome(false, ["No application pool is named, so none was stopped."]);
        }

        // Listed before the stop: a stopped pool's workers are what is waited for.
        AppcmdOutput listed = host.RunAppcmd($"list wp /apppool.name:\"{applicationPool}\"");
        IReadOnlyList<int> workers = ParseWorkerProcesses(listed.Text);

        AppcmdOutput stop = host.RunAppcmd($"stop apppool /apppool.name:\"{applicationPool}\"");
        if (stop.ExitCode != 0)
        {
            return new ApplicationPoolStopOutcome(false,
            [
                $"The application pool \"{applicationPool}\" was not stopped by this run: appcmd ended with " +
                $"{stop.ExitCode.ToString(CultureInfo.InvariantCulture)} ({stop.Text.Trim()})."
            ]);
        }

        var log = new List<string> { $"The application pool \"{applicationPool}\" was stopped." };
        var running = new List<int>(workers);
        TimeSpan waited = TimeSpan.Zero;
        running.RemoveAll(id => !host.IsWorkerProcessRunning(id));
        while (running.Count > 0 && waited < limit)
        {
            host.Pause(PollInterval);
            waited += PollInterval;
            running.RemoveAll(id => !host.IsWorkerProcessRunning(id));
        }

        string seconds = waited.TotalSeconds.ToString("0.##", CultureInfo.InvariantCulture);
        if (workers.Count == 0)
        {
            log.Add("IIS listed no worker process of it.");
        }
        else if (running.Count == 0)
        {
            log.Add($"Its worker processes have exited ({Join(workers)}), after {seconds} s.");
        }
        else
        {
            log.Add($"Its worker processes were still running after {seconds} s ({Join(running)}); " +
                "the Windows Installer will find them holding files in use.");
        }

        return new ApplicationPoolStopOutcome(true, log);
    }

    /// <summary>
    /// Reads the process identifiers out of what <c>appcmd list wp</c> prints, one worker per line:
    /// <c>WP "3577" (applicationPool:DefaultAppPool)</c>.
    /// </summary>
    /// <param name="output">What appcmd printed.</param>
    /// <returns>The identifiers, in the order listed; none when the output lists no worker.</returns>
    public static IReadOnlyList<int> ParseWorkerProcesses(string output)
    {
        var identifiers = new List<int>();
        foreach (string line in output.Split('\r', '\n'))
        {
            // WP, the identifier in quotes, the rest: three parts when the quote is closed.
            string[] parts = line.Trim().Split('"');
            if (parts.Length >= 3 && parts[0] == "WP " &&
                int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out int identifier))
            {
                identifiers.Add(identifier);
            }
        }

        return identifiers;
    }

    private static string Join(IEnumerable<int> identifiers) =>
        string.Join(", ", identifiers.Select(id => id.ToString(CultureInfo.InvariantCulture)));
}
