using TameMyCerts.Acme.Domain.Configuration;

namespace TameMyCerts.Acme.Server.Logging;

/// <summary>
/// Where the Diagnostic Log's rolling files go and how much disk they may take (ADR 0009). Level
/// control is not here: it is the standard <c>Logging:LogLevel</c> section, which reloads at
/// runtime.
/// </summary>
public sealed class DiagnosticLogOptions
{
    /// <summary>The configuration section these options are bound from.</summary>
    public const string SectionName = DeploymentSettings.DiagnosticLogSection;

    /// <summary>
    /// The prefix of every file: <c>acme-&lt;process id&gt;-&lt;yyyyMMdd&gt;.log</c>, rolled by size as
    /// <c>acme-&lt;process id&gt;-&lt;yyyyMMdd&gt;_NNN.log</c>.
    /// </summary>
    public const string FileNamePrefix = "acme-";

    /// <summary>The extension of every file, rolled ones included.</summary>
    public const string FileNameExtension = ".log";

    /// <summary>The prefix of the files one process writes, which the sweep never takes the newest of.</summary>
    public static string ProcessFilePrefix(int processId) => $"{FileNamePrefix}{processId}-";

    /// <summary>
    /// The directory. Under the machine's program data by default rather than beside the
    /// binaries, because the application pool identity cannot write under Program Files; the
    /// installer creates it and grants the service identity write access (ADR 0030).
    /// </summary>
    public string Directory { get; set; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        DeploymentSettings.ProductDirectoryName,
        DeploymentSettings.ServerDirectoryName,
        DeploymentSettings.LogDirectoryName);

    /// <summary>A file rolls at this size. Ten megabytes.</summary>
    public long FileSizeLimitBytes { get; set; } = 10L * 1024 * 1024;

    /// <summary>
    /// How many files are kept, the current one included; the oldest goes when a roll would
    /// exceed it. Thirty-one, so that with daily rolling the age limit decides on an ordinary
    /// server and the count only caps a busy one; with the size it gives a known worst case
    /// documented next to the database sizing formula, since they compete for the same disk.
    /// </summary>
    public int RetainedFileCountLimit { get; set; } = 31;

    /// <summary>
    /// How many days a file stays after its last write; older ones are deleted. Fourteen, since
    /// the log holds personal data and should have a retention measured in time.
    /// </summary>
    public int RetainedDays { get; set; } = 14;

    /// <summary>
    /// The most disk the Diagnostic Log takes: this many files of this size for the running
    /// process, and as many again left by a worker that overlapped it during an application pool
    /// recycle, until the hourly sweep removes them. Files older than <see cref="RetainedDays"/> go
    /// too, so on a quiet server the footprint is smaller, never larger.
    /// </summary>
    public long WorstCaseFootprintBytes => 2 * FileSizeLimitBytes * RetainedFileCountLimit;
}
