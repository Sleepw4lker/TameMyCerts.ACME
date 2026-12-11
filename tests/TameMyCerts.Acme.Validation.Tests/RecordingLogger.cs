using Microsoft.Extensions.Logging;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>Keeps every formatted message, so that a test can assert what an operator would read.</summary>
internal sealed class RecordingLogger<T>(bool enabled = true) : ILogger<T>
{
    internal List<string> Messages { get; } = [];

    /// <summary>The same messages with the level each was written at.</summary>
    internal List<(LogLevel Level, string Message)> Entries { get; } = [];

    /// <summary>The exception each message was written with, in the same order; null where there was none.</summary>
    internal List<Exception?> Exceptions { get; } = [];

    public IDisposable? BeginScope<TState>(TState state)
        where TState : notnull => null;

    public bool IsEnabled(LogLevel logLevel) => enabled;

    public void Log<TState>(
        LogLevel logLevel,
        EventId eventId,
        TState state,
        Exception? exception,
        Func<TState, Exception?, string> formatter)
    {
        string message = formatter(state, exception);
        Messages.Add(message);
        Entries.Add((logLevel, message));
        Exceptions.Add(exception);
    }
}
