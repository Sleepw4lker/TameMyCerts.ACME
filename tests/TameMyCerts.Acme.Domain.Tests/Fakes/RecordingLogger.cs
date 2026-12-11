using Microsoft.Extensions.Logging;

namespace TameMyCerts.Acme.Domain.Tests.Fakes;

/// <summary>Keeps every formatted message with the level it was written at, so that a test can assert what an administrator would read.</summary>
internal sealed class RecordingLogger<T> : ILogger<T>
{
    internal List<(LogLevel Level, string Message)> Entries { get; } = [];

    public IDisposable? BeginScope<TState>(TState state)
        where TState : notnull => null;

    public bool IsEnabled(LogLevel logLevel) => true;

    public void Log<TState>(
        LogLevel logLevel,
        EventId eventId,
        TState state,
        Exception? exception,
        Func<TState, Exception?, string> formatter) =>
        Entries.Add((logLevel, formatter(state, exception)));
}
