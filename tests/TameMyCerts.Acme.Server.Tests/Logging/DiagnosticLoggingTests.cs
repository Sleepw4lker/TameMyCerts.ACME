using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Serilog.Core;
using Serilog.Debugging;
using Serilog.Events;
using Serilog.Parsing;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Server.Logging;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Logging;

/// <summary>
/// The Diagnostic Log behind the standard logging abstraction: per-process files under the
/// configured directory, invalid settings refused at startup, and sink failures surfaced through
/// the health signal rather than discarded.
/// </summary>
[Collection(SerilogSelfLogGroup.Name)]
public sealed partial class DiagnosticLoggingTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "tamemycerts-acme-tests", "logging-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        SelfLog.Disable();

        if (Directory.Exists(_directory))
        {
            Directory.Delete(_directory, recursive: true);
        }
    }

    private static IConfiguration Configuration(params (string Key, string? Value)[] values) =>
        new ConfigurationBuilder().AddInMemoryCollection(values.ToDictionary(pair => pair.Key, pair => pair.Value)).Build();

    private static ServiceProvider Build(IConfiguration configuration)
    {
        ServiceCollection services = new();
        services.AddSingleton(TimeProvider.System);
        services.AddSingleton<LoggingHealth>();
        services.AddLogging(logging => logging.AddDiagnosticLog(configuration));

        return services.BuildServiceProvider();
    }

    [Fact]
    public void Registers_Serilog_as_the_only_provider_under_the_standard_factory_with_the_options_bound()
    {
        using ServiceProvider services = Build(Configuration(
            ("Acme:DiagnosticLog:Directory", _directory),
            ("Acme:DiagnosticLog:FileSizeLimitBytes", "1024"),
            ("Acme:DiagnosticLog:RetainedFileCountLimit", "2")));

        IEnumerable<ILoggerProvider> providers = services.GetServices<ILoggerProvider>();
        DiagnosticLogOptions options = services.GetRequiredService<IOptions<DiagnosticLogOptions>>().Value;

        Assert.Equal("SerilogLoggerProvider", Assert.Single(providers).GetType().Name);
        Assert.Equal(_directory, options.Directory);
        Assert.Equal(1024, options.FileSizeLimitBytes);
        Assert.Equal(2, options.RetainedFileCountLimit);
        Assert.NotNull(services.GetRequiredService<DiagnosticLogHealthReporter>());
    }

    [Fact]
    public void Providers_registered_before_the_Diagnostic_Log_are_removed()
    {
        // The host's default builder registers the console, debug and Event Log providers first;
        // none of them may keep writing beside the Diagnostic Log.
        IConfiguration configuration = Configuration(("Acme:DiagnosticLog:Directory", _directory));
        ServiceCollection collection = new();
        collection.AddSingleton(TimeProvider.System);
        collection.AddSingleton<LoggingHealth>();
        collection.AddLogging(logging =>
        {
            logging.AddProvider(new LogCapture());
            logging.AddDiagnosticLog(configuration);
        });
        using ServiceProvider services = collection.BuildServiceProvider();

        Assert.Equal("SerilogLoggerProvider", Assert.Single(services.GetServices<ILoggerProvider>()).GetType().Name);
    }

    [Fact]
    public void Writes_a_per_process_file_under_the_directory_once_the_first_line_is_logged()
    {
        using ServiceProvider services = Build(Configuration(("Acme:DiagnosticLog:Directory", _directory)));
        ILogger logger = services.GetRequiredService<ILoggerFactory>().CreateLogger("Test");

        LogHello(logger);
        services.Dispose();

        string expected = DiagnosticLogging.FilePathFor(new DiagnosticLogOptions { Directory = _directory }, Environment.ProcessId);
        Assert.Equal(Path.Combine(_directory, $"acme-{Environment.ProcessId}-.log"), expected);
        Assert.Contains("WRN - Test hello", File.ReadAllText(Assert.Single(Directory.GetFiles(_directory))));
    }

    [Theory]
    [InlineData(null, false, false)]
    [InlineData("Debug", false, true)]
    public void With_the_shipped_settings_the_file_holds_no_Debug_line_and_Logging_LogLevel_decides_what_it_does_hold(
        string? defaultLevel,
        bool entityFrameworkDebugWritten,
        bool applicationDebugWritten)
    {
        // The real pipeline, as the host builds it: the shipped settings, the logging section handed to the
        // factory, the provider registered by AddDiagnosticLog, and the file read back. Asserting through a
        // capturing provider cannot see a filter rule that names the Serilog provider.
        ConfigurationBuilder builder = new();
        builder.AddJsonFile(Path.Combine(WorkingTree.Root, "src/TameMyCerts.Acme.Server/appsettings.json"), optional: false);
        builder.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Acme:DiagnosticLog:Directory"] = _directory,
            ["Logging:LogLevel:Default"] = defaultLevel ?? "Warning",
        });
        IConfiguration configuration = builder.Build();
        ServiceCollection services = new();
        services.AddSingleton(TimeProvider.System);
        services.AddSingleton<LoggingHealth>();
        services.AddLogging(logging =>
        {
            logging.AddConfiguration(configuration.GetSection("Logging"));
            logging.AddDiagnosticLog(configuration);
        });
        ServiceProvider provider = services.BuildServiceProvider();
        ILoggerFactory factory = provider.GetRequiredService<ILoggerFactory>();

        ILogger entityFramework = factory.CreateLogger("Microsoft.EntityFrameworkCore.Database.Command");
        ILogger application = factory.CreateLogger("TameMyCerts.Acme.Server.SomeComponent");
        LogDebugLine(entityFramework, "sql-statement");
        LogDebugLine(application, "application-detail");
        LogWarningLine(application, "administrative-event");
        provider.Dispose();

        string written = File.ReadAllText(Assert.Single(Directory.GetFiles(_directory)));
        Assert.Contains("WRN - TameMyCerts.Acme.Server.SomeComponent \"administrative-event\"", written, StringComparison.Ordinal);
        Assert.Equal(entityFrameworkDebugWritten, written.Contains("sql-statement", StringComparison.Ordinal));
        Assert.Equal(applicationDebugWritten, written.Contains("application-detail", StringComparison.Ordinal));
    }

    [LoggerMessage(Level = LogLevel.Debug, Message = "{Text}")]
    private static partial void LogDebugLine(ILogger logger, string text);

    [LoggerMessage(Level = LogLevel.Warning, Message = "{Text}")]
    private static partial void LogWarningLine(ILogger logger, string text);

    [Fact]
    public void Expands_environment_variables_in_the_directory_because_the_shipped_setting_names_program_data_that_way()
    {
        // Bound verbatim, %ProgramData% would become a folder of that literal name beside the
        // binaries: the one place the log must never be.
        Environment.SetEnvironmentVariable("TAMEMYCERTS_ACME_TEST_LOGS", _directory);
        using ServiceProvider services = Build(Configuration(("Acme:DiagnosticLog:Directory", "%TAMEMYCERTS_ACME_TEST_LOGS%\\nested")));

        Assert.Equal(Path.Combine(_directory, "nested"), services.GetRequiredService<IOptions<DiagnosticLogOptions>>().Value.Directory);
    }

    [Fact]
    public void Refuses_invalid_options_at_startup()
    {
        OptionsValidationException failure = Assert.Throws<OptionsValidationException>(() =>
            Build(Configuration(("Acme:DiagnosticLog:Directory", _directory), ("Acme:DiagnosticLog:RetainedFileCountLimit", "0"))));

        Assert.Contains("Acme:DiagnosticLog:RetainedFileCountLimit", failure.Message);
    }

    [Fact]
    public void Refuses_retained_days_below_one_at_startup()
    {
        OptionsValidationException failure = Assert.Throws<OptionsValidationException>(() =>
            Build(Configuration(("Acme:DiagnosticLog:Directory", _directory), ("Acme:DiagnosticLog:RetainedDays", "0"))));

        Assert.Contains("Acme:DiagnosticLog:RetainedDays", failure.Message);
    }

    [Fact]
    public void Names_the_file_after_the_process_and_the_day()
    {
        using ServiceProvider services = Build(Configuration(("Acme:DiagnosticLog:Directory", _directory)));
        LogHello(services.GetRequiredService<ILoggerFactory>().CreateLogger("Test"));
        services.Dispose();

        string name = Path.GetFileName(Assert.Single(Directory.GetFiles(_directory)));
        Assert.Equal($"acme-{Environment.ProcessId}-{DateTime.Now:yyyyMMdd}.log", name);
    }

    [Fact]
    public void Sweeps_what_earlier_processes_left_beyond_the_retained_count()
    {
        Directory.CreateDirectory(_directory);
        File.WriteAllText(Path.Combine(_directory, "acme-1.log"), "old");
        File.WriteAllText(Path.Combine(_directory, "acme-2.log"), "older");

        using ServiceProvider services = Build(Configuration(("Acme:DiagnosticLog:Directory", _directory), ("Acme:DiagnosticLog:RetainedFileCountLimit", "1")));

        Assert.Single(Directory.GetFiles(_directory));
    }

    [Fact]
    public void Binds_the_sinks_outcomes_and_Serilogs_self_log_to_the_health_the_container_holds()
    {
        using ServiceProvider services = Build(Configuration(("Acme:DiagnosticLog:Directory", _directory)));
        LoggingHealth health = services.GetRequiredService<LoggingHealth>();

        DiagnosticLogging.BindHealth(services);
        SelfLog.WriteLine("the file could not be opened");

        Assert.Same(health, services.GetRequiredService<DiagnosticLogHealthReporter>().Health);
        Assert.True(health.DiagnosticLog.IsDegraded);
        Assert.Contains("the file could not be opened", health.DiagnosticLog.LastFailure);
    }

    [Fact]
    public void The_reporter_records_each_writes_outcome_and_rethrows_a_failure_for_Serilog_to_self_log()
    {
        LoggingHealth health = new(new FakeTimeProvider());
        FailingSink sink = new();
        DiagnosticLogHealthReporter reporter = new(sink) { Health = health };
        LogEvent logEvent = new(DateTimeOffset.UtcNow, LogEventLevel.Information, null, new MessageTemplateParser().Parse("x"), []);

        reporter.Emit(logEvent);
        Assert.False(health.DiagnosticLog.IsDegraded);

        sink.Failure = new IOException("disk full");
        Assert.Throws<IOException>(() => reporter.Emit(logEvent));
        Assert.True(health.DiagnosticLog.IsDegraded);
        Assert.Equal("disk full", health.DiagnosticLog.LastFailure);
    }

    [Fact]
    public void A_write_that_succeeds_after_a_failure_clears_the_degradation()
    {
        FakeTimeProvider clock = new();
        LoggingHealth health = new(clock);
        FailingSink sink = new() { Failure = new IOException("disk full") };
        DiagnosticLogHealthReporter reporter = new(sink) { Health = health };
        LogEvent logEvent = new(DateTimeOffset.UtcNow, LogEventLevel.Information, null, new MessageTemplateParser().Parse("x"), []);
        Assert.Throws<IOException>(() => reporter.Emit(logEvent));

        clock.Advance(TimeSpan.FromSeconds(1));
        sink.Failure = null;
        reporter.Emit(logEvent);

        Assert.False(health.DiagnosticLog.IsDegraded);
        Assert.Equal(clock.GetUtcNow(), health.DiagnosticLog.LastSucceededAt);
    }

    [Fact]
    public void A_file_that_reaches_its_size_limit_rolls_over_to_the_next_rather_than_stopping()
    {
        // docs/operations/diagnostic-log.md: a file that reaches the size limit within a day
        // continues as _001, then _002; nothing is dropped until the retention limits delete it.
        using ServiceProvider services = Build(Configuration(
            ("Acme:DiagnosticLog:Directory", _directory),
            ("Acme:DiagnosticLog:FileSizeLimitBytes", "100")));
        ILogger logger = services.GetRequiredService<ILoggerFactory>().CreateLogger("Test");

        for (int line = 0; line < 3; line++)
        {
            LogWarningLine(logger, new string('x', 80));
        }

        services.Dispose();

        string[] files = [.. Directory.GetFiles(_directory).Select(Path.GetFileName).Order(StringComparer.Ordinal)!];
        Assert.Equal(3, files.Length);
        Assert.EndsWith("_001.log", files[1], StringComparison.Ordinal);
        Assert.EndsWith("_002.log", files[2], StringComparison.Ordinal);
    }

    [Fact]
    public void The_file_starts_with_its_first_line_and_no_byte_order_mark()
    {
        using ServiceProvider services = Build(Configuration(("Acme:DiagnosticLog:Directory", _directory)));
        LogHello(services.GetRequiredService<ILoggerFactory>().CreateLogger("Test"));
        services.Dispose();

        byte[] written = File.ReadAllBytes(Assert.Single(Directory.GetFiles(_directory)));
        // The first digit of the line's timestamp, where a byte order mark would put 0xEF.
        Assert.Equal((byte)'2', written[0]);
    }

    [Fact]
    public void The_file_is_this_process_own_and_no_other_writer_can_open_it_while_it_is_written()
    {
        // Files are per process (DiagnosticLogDirectorySweep): two workers never share one, so the
        // sink holds its file for itself rather than in the slower shared mode.
        using ServiceProvider services = Build(Configuration(("Acme:DiagnosticLog:Directory", _directory)));
        LogHello(services.GetRequiredService<ILoggerFactory>().CreateLogger("Test"));
        string path = Assert.Single(Directory.GetFiles(_directory));

        Assert.Throws<IOException>(() => new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite).Dispose());
    }

    [Fact]
    public void The_reporter_tolerates_writes_before_the_container_exists()
    {
        FailingSink sink = new();
        DiagnosticLogHealthReporter reporter = new(sink);
        LogEvent logEvent = new(DateTimeOffset.UtcNow, LogEventLevel.Information, null, new MessageTemplateParser().Parse("x"), []);

        reporter.Emit(logEvent);
        reporter.ReportSelfLog("nothing to report to");
        sink.Failure = new IOException("disk full");

        Assert.Throws<IOException>(() => reporter.Emit(logEvent));
        reporter.Dispose();
        Assert.Equal(2, sink.Emitted);
    }

    private sealed class FailingSink : ILogEventSink
    {
        public Exception? Failure { get; set; }

        public int Emitted { get; private set; }

        public void Emit(LogEvent logEvent)
        {
            Emitted++;

            if (Failure is not null)
            {
                throw Failure;
            }
        }
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "hello")]
    private static partial void LogHello(ILogger logger);
}
