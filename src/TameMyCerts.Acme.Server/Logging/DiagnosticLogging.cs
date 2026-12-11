using System.Text;
using Microsoft.Extensions.Options;
using Serilog;
using Serilog.Core;
using Serilog.Debugging;
using Serilog.Extensions.Logging;
using TameMyCerts.Acme.Domain.Auditing;

using TameMyCerts.Acme.Server.Hosting;

namespace TameMyCerts.Acme.Server.Logging;

/// <summary>
/// Wires the Diagnostic Log (ADR 0009): Serilog, behind the standard logging abstraction, writing
/// rolling per-process files. Application code depends on the abstraction only.
/// </summary>
/// <remarks>
/// <para>
/// Serilog is registered as a provider under the standard logger factory rather than replacing
/// it, so that the <c>Logging:LogLevel</c> filters in application settings — which reload at
/// runtime — are genuinely in control. Serilog's own minimum is Verbose, so nothing is gated
/// before those filters are consulted. The provider is registered directly and never through
/// Serilog's <c>AddSerilog</c> extension, which also adds a filter rule naming the Serilog provider
/// at Trace; the logging stack always prefers a rule that names a provider over the
/// <c>Logging:LogLevel</c> entries, so that rule would override every one of them and write the
/// log down to Verbose whatever the settings say. Do not simplify it back. Every other provider is cleared: nothing writes to the
/// console, whose capture by the hosting module would bypass the redaction the trace applies.
/// </para>
/// <para>
/// The file is named after the process, so that two workers coexisting during an overlapped
/// application pool recycle never contend for one file; what a finished worker left is swept at
/// the next start. Files roll daily and by size, are deleted after the retained days, and are capped in count, which is the worst-case footprint
/// documented next to the database sizing formula.
/// </para>
/// </remarks>
public static class DiagnosticLogging
{
    /// <summary>Reads the options, refuses invalid ones, and puts the file sink behind the standard logging abstraction.</summary>
    public static ILoggingBuilder AddDiagnosticLog(this ILoggingBuilder logging, IConfiguration configuration)
    {
        DiagnosticLogOptions options = new();
        configuration.GetSection(DiagnosticLogOptions.SectionName).Bind(options);

        // The shipped setting names the directory as %ProgramData%..., which the configuration
        // binder hands over verbatim; unexpanded, the sink would create a folder literally called
        // %ProgramData% beside the binaries, which is the one place the log must never be.
        options.Directory = Environment.ExpandEnvironmentVariables(options.Directory);
        ValidateOptionsResult validation = new DiagnosticLogOptionsValidator().Validate(null, options);

        if (validation.Failed)
        {
            // Judged before any service exists, so the refusal is written straight to the provider.
            // Stryker disable once Statement: not killable in the fast suite: the refusal goes straight to the real Event Tracing for Windows provider, which no test there can listen to
            StartupRefusal.ReportWithoutServices(StartupRefusalCause.SettingRefused, validation.FailureMessage);

            throw new OptionsValidationException(Options.DefaultName, typeof(DiagnosticLogOptions), validation.Failures);
        }

        DiagnosticLogDirectorySweep.Run(
            options.Directory, options.RetainedFileCountLimit, options.RetainedDays, TimeProvider.System.GetUtcNow(), Environment.ProcessId);

        DiagnosticLogHealthReporter reporter = new(CreateFileSink(options));
        Logger logger = new LoggerConfiguration()
            .MinimumLevel.Verbose()
            .WriteTo.Sink(reporter)
            .CreateLogger();

        logging.ClearProviders();
        logging.Services.AddSingleton<ILoggerProvider>(_ => new SerilogLoggerProvider(logger, dispose: true));
        logging.Services.AddSingleton(reporter);
        logging.Services.AddSingleton(Options.Create(options));

        return logging;
    }

    /// <summary>The path the running process writes: <c>acme-&lt;process id&gt;-.log</c> under the directory; the file sink inserts the date before the extension.</summary>
    public static string FilePathFor(DiagnosticLogOptions options, int processId) =>
        Path.Combine(options.Directory, $"{DiagnosticLogOptions.ProcessFilePrefix(processId)}{DiagnosticLogOptions.FileNameExtension}");

    /// <summary>
    /// Binds the sink's outcomes and Serilog's self-log to the health the container holds, once
    /// it exists. Called after the application is built.
    /// </summary>
    public static void BindHealth(IServiceProvider services)
    {
        DiagnosticLogHealthReporter reporter = services.GetRequiredService<DiagnosticLogHealthReporter>();
        reporter.Health = services.GetRequiredService<LoggingHealth>();
        SelfLog.Enable(reporter.ReportSelfLog);
    }

    private static Logger CreateFileSink(DiagnosticLogOptions options) =>
        new LoggerConfiguration()
            .MinimumLevel.Verbose()
            .WriteTo.File(
                new DiagnosticLogFormatter(),
                FilePathFor(options, Environment.ProcessId),
                fileSizeLimitBytes: options.FileSizeLimitBytes,
                rollingInterval: RollingInterval.Day,
                rollOnFileSizeLimit: true,
                retainedFileCountLimit: options.RetainedFileCountLimit,
                retainedFileTimeLimit: TimeSpan.FromDays(options.RetainedDays),
                shared: false,
                encoding: new UTF8Encoding(encoderShouldEmitUTF8Identifier: false))
            .CreateLogger();
}
