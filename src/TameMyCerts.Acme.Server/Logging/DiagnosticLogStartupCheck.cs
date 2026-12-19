using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain.Auditing;

namespace TameMyCerts.Acme.Server.Logging;

/// <summary>
/// Confirms at startup that the Diagnostic Log's directory exists and can be written to and
/// listed, so that an installer that never created it, or an ACL that does not include the
/// Enrollment Identity, is a deployment error somebody can see.
/// </summary>
/// <remarks>
/// <para>
/// It does not stop the ACME Server from starting (ADR 0028), for the same reason a missing audit
/// channel does not: refusing every client because the troubleshooting log has nowhere to go would
/// be the worse outage. The verdict goes to <see cref="LoggingHealth"/> for the readiness report.
/// </para>
/// <para>
/// This is the one place a probe write is right. The sink's own outcomes cannot answer the
/// question: Serilog's file sink, unable to open its file, falls back to a sink that accepts every
/// event and writes it nowhere, and would report itself healthy for the life of the process. The
/// probe is a file of its own, written and removed, so nothing is added to the log it is checking.
/// </para>
/// </remarks>
public sealed partial class DiagnosticLogStartupCheck(
    IOptions<DiagnosticLogOptions> options,
    LoggingHealth health,
    ILogger<DiagnosticLogStartupCheck> logger) : IHostedService
{
    /// <inheritdoc/>
    public Task StartAsync(CancellationToken cancellationToken)
    {
        string directory = options.Value.Directory;

        // A name of its own each time, because two workers can be starting at once during an
        // overlapped application pool recycle, and the file goes away with the handle, so a crash
        // in the middle of the check leaves nothing behind for the next one to trip over.
        string probe = Path.Combine(directory, $"{DiagnosticLogOptions.FileNamePrefix}{Guid.NewGuid():N}.probe");

        try
        {
            Directory.CreateDirectory(directory);
            using (File.Create(probe, bufferSize: 1, FileOptions.DeleteOnClose))
            {
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            string problem =
                $"The Diagnostic Log's directory '{directory}' cannot be written to: {exception.Message} " +
                $"Create it and grant the identity this ACME Server runs as write access, or point " +
                $"{DiagnosticLogOptions.SectionName}:{nameof(DiagnosticLogOptions.Directory)} somewhere it has it.";

            Log.DirectoryNotWritable(logger, exception, problem);
            health.RecordDirectoryProblem(problem);

            return Task.CompletedTask;
        }

        try
        {
            // The sweep lists the directory to find old files; one that can be written but not
            // listed fills up without bound, which the sweep itself cannot report.
            // Stryker disable once String: opening the directory for listing needs the List Folder right whatever the pattern, and what is found is discarded
            _ = Directory.EnumerateFiles(directory, DiagnosticLogOptions.FileNamePrefix + "*").Any();
        }
        catch (UnauthorizedAccessException exception)
        {
            string problem =
                $"The Diagnostic Log's directory '{directory}' can be written to but not listed: {exception.Message} " +
                $"Old Diagnostic Log files cannot be swept, so the directory grows without bound. Grant the " +
                $"Enrollment Identity, the identity this ACME Server runs as, the List folder contents permission on it.";

            Log.DirectoryNotListable(logger, exception, problem);
            health.RecordDirectoryProblem(problem);

            return Task.CompletedTask;
        }

        Log.DirectoryWritable(logger, directory);

        return Task.CompletedTask;
    }

    /// <inheritdoc/>
    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    private static partial class Log
    {
        [LoggerMessage(Level = LogLevel.Error, Message = "{Problem} Nothing is being written to the Diagnostic Log.")]
        public static partial void DirectoryNotWritable(ILogger logger, Exception exception, string problem);

        [LoggerMessage(Level = LogLevel.Error, Message = "{Problem}")]
        public static partial void DirectoryNotListable(ILogger logger, Exception exception, string problem);

        [LoggerMessage(Level = LogLevel.Information, Message = "The Diagnostic Log is being written to {Directory}.")]
        public static partial void DirectoryWritable(ILogger logger, string directory);
    }
}
