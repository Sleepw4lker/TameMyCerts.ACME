namespace TameMyCerts.Acme.Installer.CustomActions;

/// <summary>
/// What <see cref="ApplicationPoolStop"/> needs of the host: IIS's command line tool, the process
/// list, and time passing. The custom action's own implementation holds no logic.
/// </summary>
public interface IApplicationPoolHost
{
    /// <summary>Runs <c>appcmd.exe</c> with these arguments and waits for it to end.</summary>
    /// <param name="arguments">The arguments, as appcmd reads them.</param>
    /// <returns>Its exit code and what it printed.</returns>
    AppcmdOutput RunAppcmd(string arguments);

    /// <summary>Whether an IIS worker process with this identifier is still running.</summary>
    /// <param name="processId">The process identifier appcmd listed.</param>
    /// <returns>
    /// <see langword="true"/> while a process with this identifier is an IIS worker process.
    /// </returns>
    bool IsWorkerProcessRunning(int processId);

    /// <summary>Waits before the processes are looked at again.</summary>
    /// <param name="interval">How long.</param>
    void Pause(TimeSpan interval);
}
