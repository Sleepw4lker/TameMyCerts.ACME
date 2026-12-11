using Microsoft.Extensions.Logging;

namespace TameMyCerts.Acme.Server.Tests.Fakes;

/// <summary>
/// Stands in for the Diagnostic Log's file sink: keeps every entry that passed the standard
/// logging filters, rendered the way a line would be, scope values included. Diagnostic Log
/// content is never asserted on — except to prove that a secret is not in it, and for the
/// protocol trace, which is a feature with a documented shape.
/// </summary>
public sealed class LogCapture : ILoggerProvider, ISupportExternalScope
{
    private readonly List<LogCaptureEntry> _entries = [];
    private IExternalScopeProvider? _scopes;

    public IReadOnlyList<LogCaptureEntry> Entries
    {
        get
        {
            lock (_entries)
            {
                return [.. _entries];
            }
        }
    }

    public ILogger CreateLogger(string categoryName) => new CaptureLogger(this, categoryName);

    public void SetScopeProvider(IExternalScopeProvider scopeProvider) => _scopes = scopeProvider;

    public void Dispose()
    {
    }

    private void Add(LogCaptureEntry entry)
    {
        lock (_entries)
        {
            _entries.Add(entry);
        }
    }

    /// <summary>A scope as a line would carry it: the correlation identifier is a dictionary, whose own text says nothing.</summary>
    private static string Describe(object? scope) => scope is IEnumerable<KeyValuePair<string, object>> pairs
        ? string.Join(", ", pairs.Select(pair => $"{pair.Key}={pair.Value}"))
        : scope?.ToString() ?? string.Empty;

    private sealed class CaptureLogger(LogCapture capture, string category) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull =>
            capture._scopes?.Push(state);

        public bool IsEnabled(LogLevel logLevel) => logLevel is not LogLevel.None;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            List<string> scopes = [];
            capture._scopes?.ForEachScope((scope, list) => list.Add(Describe(scope)), scopes);

            capture.Add(new LogCaptureEntry(category, logLevel, formatter(state, exception), exception?.ToString(), scopes));
        }
    }
}

/// <summary>One captured entry, with everything a line would carry.</summary>
public sealed record LogCaptureEntry(string Category, LogLevel Level, string Message, string? Exception, IReadOnlyList<string> Scopes)
{
    /// <summary>Everything, in one string, for asserting that a value is nowhere in it.</summary>
    public string Rendered => string.Join(" ", [Category, Level.ToString(), Message, Exception ?? string.Empty, .. Scopes]);
}
