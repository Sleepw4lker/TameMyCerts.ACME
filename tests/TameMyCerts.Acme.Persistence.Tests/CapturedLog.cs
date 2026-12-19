using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;

namespace TameMyCerts.Acme.Persistence.Tests;

/// <summary>
/// The lines a context writes to the Diagnostic Log, by category and level, for a test that asserts
/// what an operator would read there.
/// </summary>
public sealed class CapturedLog : ILoggerFactory
{
    /// <summary>The category Entity Framework Core writes each statement, and each failed one, under.</summary>
    public const string CommandCategory = "Microsoft.EntityFrameworkCore.Database.Command";

    private readonly ConcurrentQueue<CapturedLogLine> _lines = new();

    public IReadOnlyList<CapturedLogLine> Lines => [.. _lines];

    /// <summary>The lines of Entity Framework Core's failed statements, in the order they were written.</summary>
    public IReadOnlyList<CapturedLogLine> FailedStatements =>
        [.. _lines.Where(line => line.Category == CommandCategory && line.EventId == 20102)];

    public ILogger CreateLogger(string categoryName) => new Logger(categoryName, _lines);

    public void AddProvider(ILoggerProvider provider)
    {
    }

    public void Dispose()
    {
    }

    private sealed class Logger(string category, ConcurrentQueue<CapturedLogLine> lines) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            lines.Enqueue(new CapturedLogLine(category, logLevel, eventId.Id, formatter(state, exception)));
    }
}

/// <summary>One line of a <see cref="CapturedLog"/>.</summary>
public sealed record CapturedLogLine(string Category, LogLevel Level, int EventId, string Message);
