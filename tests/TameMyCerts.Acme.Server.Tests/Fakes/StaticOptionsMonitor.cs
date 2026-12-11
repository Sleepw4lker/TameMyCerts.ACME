using Microsoft.Extensions.Options;

namespace TameMyCerts.Acme.Server.Tests.Fakes;

/// <summary>Hands out one options instance, live: a test mutates it to stand in for a configuration reload.</summary>
public sealed class StaticOptionsMonitor<TOptions>(TOptions options) : IOptionsMonitor<TOptions>
{
    public TOptions CurrentValue => options;

    public TOptions Get(string? name) => options;

    public IDisposable? OnChange(Action<TOptions, string?> listener) => null;
}
