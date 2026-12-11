using Microsoft.Extensions.Options;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>Hands out one options instance, live: a test mutates it to stand in for a configuration reload.</summary>
internal sealed class StaticOptionsMonitor(ValidationOptions value) : IOptionsMonitor<ValidationOptions>
{
    public ValidationOptions CurrentValue => value;

    public ValidationOptions Get(string? name) => value;

    public IDisposable? OnChange(Action<ValidationOptions, string?> listener) => null;
}
