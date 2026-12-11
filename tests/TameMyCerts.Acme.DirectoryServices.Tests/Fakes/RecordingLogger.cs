using Microsoft.Extensions.Logging;

namespace TameMyCerts.Acme.DirectoryServices.Tests.Fakes;

/// <summary>Keeps every formatted message with the level it was written at, so that a test can assert what an administrator would read.</summary>
internal sealed class RecordingLogger<T> : ILogger<T>
{
    internal List<(LogLevel Level, string Message)> Entries { get; } = [];

    /// <summary>The exception written with each entry, in the same order as <see cref="Entries"/>.</summary>
    internal List<Exception?> Exceptions { get; } = [];

    public IDisposable? BeginScope<TState>(TState state)
        where TState : notnull => null;

    public bool IsEnabled(LogLevel logLevel) => true;

    public void Log<TState>(
        LogLevel logLevel,
        EventId eventId,
        TState state,
        Exception? exception,
        Func<TState, Exception?, string> formatter)
    {
        lock (Entries)
        {
            Entries.Add((logLevel, formatter(state, exception)));
            Exceptions.Add(exception);
        }
    }
}
