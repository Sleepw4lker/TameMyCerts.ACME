using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using WixToolset.Dtf.WindowsInstaller;

namespace TameMyCerts.Acme.Installer.CustomActions;

/// <summary>
/// The custom actions the package runs through WiX's DTF. Only the net472 build carries them.
/// </summary>
public static class CustomActions
{
    /// <summary>The property the launch condition reads.</summary>
    public const string RegisteredProperty = "ASPNETCOREMODULEREGISTERED";

    /// <summary>
    /// Sets <see cref="RegisteredProperty"/> when IIS's configuration registers the ASP.NET Core
    /// Module, or when it cannot be read (the check fails open, see
    /// <see cref="AspNetCoreModuleRegistration.Inspect"/>). Immediate, before the launch conditions,
    /// in both sequences; it writes nothing and never fails the installation itself: refusing is
    /// the launch condition's, with its own message.
    /// </summary>
    /// <param name="session">The installation session.</param>
    /// <returns>Success.</returns>
    [CustomAction]
    public static ActionResult CheckAspNetCoreModuleRegistration(Session session)
    {
        // ArgumentNullException.ThrowIfNull is not in the .NET Framework.
        if (session is null)
        {
            throw new ArgumentNullException(nameof(session));
        }

        string path = AspNetCoreModuleRegistration.ConfigurationPath(
            Environment.GetFolderPath(Environment.SpecialFolder.Windows), Environment.Is64BitProcess);
        RegistrationFinding finding = AspNetCoreModuleRegistration.Inspect(
            () => new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete));

        session.Log($"{nameof(CheckAspNetCoreModuleRegistration)}: {finding.Explanation}");
        if (finding.PermitsInstallation)
        {
            session[RegisteredProperty] = "1";
        }

        return ActionResult.Success;
    }

    /// <summary>
    /// The private property <see cref="StopApplicationPoolBeforeValidation"/> sets when it stopped
    /// the application pool, which arms the restart if the installation ends before its script runs.
    /// Private, so that no command line can set it.
    /// </summary>
    public const string StoppedProperty = "ApplicationPoolStoppedBeforeValidation";

    /// <summary>
    /// Stops the application pool named by <c>APPPOOLNAME</c> and waits until its worker processes
    /// have exited, so that InstallValidate finds no process of the ACME Server holding files in use
    /// (issue 1350, ADR 0095). Immediate, directly before InstallValidate, never during a major
    /// upgrade's removal of the old product. It never fails the installation: whatever it could not
    /// do, it logs.
    /// </summary>
    /// <param name="session">The installation session.</param>
    /// <returns>Success.</returns>
    [CustomAction]
    public static ActionResult StopApplicationPoolBeforeValidation(Session session)
    {
        if (session is null)
        {
            throw new ArgumentNullException(nameof(session));
        }

        ApplicationPoolStopOutcome outcome = ApplicationPoolStop.Run(
            session["APPPOOLNAME"], new SystemApplicationPoolHost(), ApplicationPoolStop.WaitLimit);
        foreach (string line in outcome.Log)
        {
            session.Log($"{nameof(StopApplicationPoolBeforeValidation)}: {line}");
        }

        if (outcome.Stopped)
        {
            session[StoppedProperty] = "1";
        }

        return ActionResult.Success;
    }

    /// <summary>
    /// Deletes the audit channel's folders of earlier versions, now that the registration names this
    /// version's (issue 1794, ADR 0023). Deferred, after the old product's removal, so that a rollback
    /// can hardly follow it; its CustomActionData is this version's folder. A folder still held is
    /// left for the next installation or repair. It never fails the installation.
    /// </summary>
    /// <param name="session">The installation session.</param>
    /// <returns>Success.</returns>
    [CustomAction]
    public static ActionResult RemoveEarlierAuditChannelFolders(Session session)
    {
        if (session is null)
        {
            throw new ArgumentNullException(nameof(session));
        }

        IReadOnlyList<string> log = AuditChannelFolders.RemoveEarlierVersions(
            session["CustomActionData"], new SystemAuditChannelHost());
        foreach (string line in log)
        {
            session.Log($"{nameof(RemoveEarlierAuditChannelFolders)}: {line}");
        }

        return ActionResult.Success;
    }

    /// <summary>
    /// Rollback: registers the audit channel's manifest again from the folder the registration named
    /// before this installation registered its own (issue 1794). Its CustomActionData is the resource
    /// library that registration named. It never fails the rollback.
    /// </summary>
    /// <param name="session">The installation session.</param>
    /// <returns>Success.</returns>
    [CustomAction]
    public static ActionResult RestoreAuditChannelRegistration(Session session)
    {
        if (session is null)
        {
            throw new ArgumentNullException(nameof(session));
        }

        IReadOnlyList<string> log = AuditChannelFolders.RestoreRegistration(
            session["CustomActionData"], new SystemAuditChannelHost());
        foreach (string line in log)
        {
            session.Log($"{nameof(RestoreAuditChannelRegistration)}: {line}");
        }

        return ActionResult.Success;
    }

    /// <summary>The file system and wevtutil, as they are. No logic of its own.</summary>
    [ExcludeFromCodeCoverage]
    private sealed class SystemAuditChannelHost : IAuditChannelHost
    {
        // A 64-bit process (the x64 custom action host), so System32 is the 64-bit folder.
        private static readonly string s_wevtutil = Path.Combine(Environment.SystemDirectory, "wevtutil.exe");

        public IReadOnlyList<string> ListFolders(string parent) =>
            Directory.Exists(parent) ? Directory.GetDirectories(parent) : [];

        public void DeleteFolder(string folder) => Directory.Delete(folder, recursive: true);

        public bool FileExists(string path) => File.Exists(path);

        public WevtutilOutput RunWevtutil(string arguments)
        {
            var start = new ProcessStartInfo(s_wevtutil, arguments)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            try
            {
                using var process = Process.Start(start);
                Task<string> errors = process.StandardError.ReadToEndAsync();
                string output = process.StandardOutput.ReadToEnd();
                process.WaitForExit();
                return new WevtutilOutput(process.ExitCode, output + errors.GetAwaiter().GetResult());
            }
            catch (System.ComponentModel.Win32Exception exception)
            {
                // wevtutil is not there, or may not be started: nothing registered through it.
                return new WevtutilOutput(-1, exception.Message);
            }
        }
    }

    /// <summary>IIS's command line tool and the process list, as they are. No logic of its own.</summary>
    [ExcludeFromCodeCoverage]
    private sealed class SystemApplicationPoolHost : IApplicationPoolHost
    {
        // A 64-bit process (the x64 custom action host), so System32 is the 64-bit folder IIS is in.
        private static readonly string s_appcmd = Path.Combine(Environment.SystemDirectory, "inetsrv", "appcmd.exe");

        public AppcmdOutput RunAppcmd(string arguments)
        {
            var start = new ProcessStartInfo(s_appcmd, arguments)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            try
            {
                using var process = Process.Start(start);
                Task<string> errors = process.StandardError.ReadToEndAsync();
                string output = process.StandardOutput.ReadToEnd();
                process.WaitForExit();
                return new AppcmdOutput(process.ExitCode, output + errors.GetAwaiter().GetResult());
            }
            catch (System.ComponentModel.Win32Exception exception)
            {
                // appcmd is not there, or may not be started: nothing to stop through it.
                return new AppcmdOutput(-1, exception.Message);
            }
        }

        // By the process list, which needs no handle on a process that runs as another identity.
        // A process of another name under the same identifier is not the worker any more.
        public bool IsWorkerProcessRunning(int processId)
        {
            try
            {
                using var process = Process.GetProcessById(processId);
                return string.Equals(process.ProcessName, "w3wp", StringComparison.OrdinalIgnoreCase);
            }
            catch (ArgumentException)
            {
                // No process has this identifier any more.
                return false;
            }
            catch (InvalidOperationException)
            {
                // The process exited between being found and its name being read: the name comes
                // from a second look at the process list, which no longer has it. A stopping worker
                // does exactly this, so it has exited.
                return false;
            }
        }

        public void Pause(TimeSpan interval) => Thread.Sleep(interval);
    }
}
