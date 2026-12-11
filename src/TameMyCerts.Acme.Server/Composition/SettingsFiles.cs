using Microsoft.Extensions.Configuration.Json;

namespace TameMyCerts.Acme.Server.Composition;

/// <summary>
/// The JSON settings files, read so that a file that is missing, cannot be read or is not valid
/// JSON on a reload keeps the file's last good reading in force rather than emptying it (ADR 0059).
/// </summary>
/// <remarks>
/// The framework's own JSON source, on a reload of a file that does not parse, replaces the file's
/// data with nothing before it throws, raises no reload, and loses the exception on the file
/// watcher's thread: nothing hears the failure, and the next reload of any other source rebinds
/// every section from the shipped defaults. An optional file that is gone it reads as empty and
/// reloads at once, and a file it cannot open throws on the watcher's thread, unheard. Every JSON
/// source the host adds is replaced by a <see cref="SettingsFileSource"/> instead, whose provider
/// keeps what it had and reports the file to the <see cref="ConfigurationReloadJudge"/>.
/// </remarks>
public static class SettingsFiles
{
    /// <summary>
    /// Replaces each of the host's JSON settings sources with a <see cref="SettingsFileSource"/>
    /// reading the same file, optional or not, watched or not, as it was.
    /// </summary>
    /// <param name="configuration">The configuration the host's sources were added to.</param>
    public static void KeepLastGoodSettingsFiles(this IConfigurationBuilder configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);

        IList<IConfigurationSource> sources = configuration.Sources;

        for (int index = 0; index < sources.Count; index++)
        {
            if (sources[index].GetType() == typeof(JsonConfigurationSource))
            {
                var json = (JsonConfigurationSource)sources[index];
                sources[index] = new SettingsFileSource
                {
                    FileProvider = json.FileProvider,
                    Path = json.Path!,
                    Optional = json.Optional,
                    ReloadDelay = json.ReloadDelay,
                    OnLoadException = json.OnLoadException,
                    WatchForChanges = json.ReloadOnChange,
                };
            }
        }
    }

    /// <summary>
    /// Has every settings file of the application's configuration report its reloads to the
    /// judge the container holds. Called after the application is built, when both exist.
    /// </summary>
    /// <param name="services">The application's services.</param>
    public static void ReportReloads(IServiceProvider services)
    {
        ArgumentNullException.ThrowIfNull(services);

        var configuration = (IConfigurationRoot)services.GetRequiredService<IConfiguration>();
        ConfigurationReloadJudge judge = services.GetRequiredService<ConfigurationReloadJudge>();

        foreach (SettingsFileProvider provider in configuration.Providers.OfType<SettingsFileProvider>())
        {
            provider.Judge = judge;
        }
    }
}
