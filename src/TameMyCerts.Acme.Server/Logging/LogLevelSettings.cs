namespace TameMyCerts.Acme.Server.Logging;

/// <summary>
/// The <c>Logging:LogLevel</c> levels, provider-specific ones (<c>Logging:&lt;Provider&gt;:LogLevel</c>)
/// included, read the way the logging stack reads them, so that a reload with one it would refuse
/// is judged like a rejected <c>Acme</c> section (ADR 0059).
/// </summary>
/// <remarks>
/// The logging stack parses every level as a <see cref="LogLevel"/>, ignoring case, and skips an
/// empty one. One that does not parse throws inside its options monitor's change callback, on the
/// file watcher's thread, where nothing hears it: the previous filters stay in force, which is
/// right, but without this nothing said so, and the next start failed on the value.
/// </remarks>
public static class LogLevelSettings
{
    /// <summary>The configuration section the logging stack reads its filters from.</summary>
    public const string SectionName = "Logging";

    private const string LevelsKey = "LogLevel";

    /// <summary>Every level the logging stack would refuse, by its full key, each with a sentence naming it.</summary>
    public static IReadOnlyDictionary<string, string> Refused(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);

        Dictionary<string, string> refused = new(StringComparer.OrdinalIgnoreCase);

        foreach (IConfigurationSection child in configuration.GetSection(SectionName).GetChildren())
        {
            IConfigurationSection levels = string.Equals(child.Key, LevelsKey, StringComparison.OrdinalIgnoreCase)
                ? child
                : child.GetSection(LevelsKey);

            foreach (IConfigurationSection level in levels.GetChildren())
            {
                if (!string.IsNullOrEmpty(level.Value) && !Enum.TryParse(level.Value, ignoreCase: true, out LogLevel _))
                {
                    refused[level.Path] =
                        $"{level.Path}: '{level.Value}' is not a log level; it takes Trace, Debug, Information, Warning, Error, Critical or None.";
                }
            }
        }

        return refused;
    }
}
