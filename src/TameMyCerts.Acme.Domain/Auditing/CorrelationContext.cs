using System.Security.Cryptography;
using Microsoft.Extensions.Logging;

namespace TameMyCerts.Acme.Domain.Auditing;

/// <summary>
/// The correlation identifier of whatever is running: an HTTP request's, or a background work
/// item's own. Stamped on every Diagnostic Log line written inside its scope and carried in
/// every Audit Event, so that the two can be read together.
/// </summary>
/// <remarks>
/// A request reuses the framework's own identifier rather than minting a second; a background
/// work item mints one, because Validation and cleanup have no request to borrow from — and
/// that is where correlation matters most, since no client is watching. The identifier follows
/// the asynchronous flow, so that whatever a scope awaits still reads it.
/// </remarks>
public sealed class CorrelationContext(ILogger<CorrelationContext> logger)
{
    /// <summary>The name the identifier is logged under, on every Diagnostic Log line.</summary>
    public const string PropertyName = "CorrelationId";

    /// <summary>What a line outside any scope shows, so that the column is never empty.</summary>
    public const string None = "-";

    private const int BackgroundIdentifierBytes = 8;

    private readonly AsyncLocal<string?> _current = new();

    /// <summary>The identifier in force, or <see cref="None"/> outside any scope.</summary>
    public string Current => _current.Value ?? None;

    /// <summary>A fresh identifier for work that has no request to borrow one from.</summary>
    public static string NewIdentifier() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(BackgroundIdentifierBytes));

    /// <summary>
    /// Makes the identifier current, and the Diagnostic Log carry it, until the scope is disposed;
    /// whatever was current before comes back then.
    /// </summary>
    public IDisposable Begin(string correlationId)
    {
        string? previous = _current.Value;
        _current.Value = correlationId;

        return new Scope(this, previous, logger.BeginScope(new Dictionary<string, object> { [PropertyName] = correlationId }));
    }

    private sealed class Scope(CorrelationContext context, string? previous, IDisposable? logScope) : IDisposable
    {
        public void Dispose()
        {
            logScope?.Dispose();
            context._current.Value = previous;
        }
    }
}
