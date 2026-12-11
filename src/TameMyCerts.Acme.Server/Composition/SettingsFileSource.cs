using Microsoft.Extensions.Configuration.Json;

namespace TameMyCerts.Acme.Server.Composition;

/// <summary>A JSON settings file whose reloads keep the last good reading (see <see cref="SettingsFiles"/>).</summary>
/// <remarks>
/// <see cref="FileConfigurationSource.ReloadOnChange"/> stays off, because the framework's watcher
/// reloads the file its own way; <see cref="WatchForChanges"/> has the provider watch it instead.
/// </remarks>
public sealed class SettingsFileSource : JsonConfigurationSource
{
    /// <summary>Whether a save of the file reloads it.</summary>
    public bool WatchForChanges { get; init; }

    /// <inheritdoc/>
    public override IConfigurationProvider Build(IConfigurationBuilder builder)
    {
        EnsureDefaults(builder);

        return new SettingsFileProvider(this);
    }
}
