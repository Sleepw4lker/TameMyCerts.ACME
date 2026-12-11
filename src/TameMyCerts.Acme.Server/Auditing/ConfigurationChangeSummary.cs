using System.Globalization;

namespace TameMyCerts.Acme.Server.Auditing;

/// <summary>
/// What changed between two readings of the configuration, in one line, never the value of a
/// secret: what the configuration-reload Audit Event carries.
/// </summary>
public static class ConfigurationChangeSummary
{
    /// <summary>The part of the configuration whose reload is audited: everything under the ACME Server's own section and the logging levels.</summary>
    public static readonly IReadOnlyList<string> AuditedSections = ["Acme", "Logging"];

    /// <summary>What replaces a secret's value on either side of a change.</summary>
    public const string Redacted = "(redacted)";

    private static readonly string[] s_secretMarkers = ["ConnectionString", "Password", "Secret", "Credential", "Token"];

    /// <summary>
    /// The readable values under the audited sections, keyed by full path, a list as one entry with
    /// its items joined (<see cref="ValueOf"/>) rather than one entry per index.
    /// </summary>
    public static IReadOnlyDictionary<string, string> Snapshot(IConfiguration configuration)
    {
        Dictionary<string, string> values = new(StringComparer.OrdinalIgnoreCase);

        foreach (string section in AuditedSections)
        {
            Collect(configuration.GetSection(section), values);
        }

        return values;
    }

    /// <summary>
    /// The value at a key as an administrator wrote it: a list's items joined with commas, in
    /// order, or the key's own value, or <see langword="null"/> when it holds neither.
    /// </summary>
    /// <remarks>
    /// The configuration holds a JSON array as one key per index (<c>RetryDelays:0</c>,
    /// <c>RetryDelays:1</c>), and lists its children with the indices in numeric order.
    /// </remarks>
    public static string? ValueOf(IConfigurationSection section) => ListOf(section) ?? section.Value;

    private static void Collect(IConfigurationSection section, Dictionary<string, string> values)
    {
        string? list = ListOf(section);

        if ((list ?? section.Value) is string value)
        {
            values[section.Path] = value;
        }

        if (list is null)
        {
            foreach (IConfigurationSection child in section.GetChildren())
            {
                Collect(child, values);
            }
        }
    }

    /// <summary>The items of a list joined, or <see langword="null"/> when the section has children that are not all indices, or none.</summary>
    private static string? ListOf(IConfigurationSection section)
    {
        IConfigurationSection[] children = [.. section.GetChildren()];

        return children.Length > 0 && children.All(child => int.TryParse(child.Key, NumberStyles.None, CultureInfo.InvariantCulture, out _))
            ? string.Join(',', children.Select(child => child.Value))
            : null;
    }

    /// <summary>
    /// <paramref name="reading"/> with the values under <paramref name="section"/> taken from
    /// <paramref name="inForce"/> instead: for a section whose change was refused, so that the
    /// diff does not record as applied what never took effect.
    /// </summary>
    /// <remarks>
    /// A key is under the section when it is the section's own path or below it, matched at a
    /// section boundary: <c>Acme:ValidationX</c> is not under <c>Acme:Validation</c>.
    /// </remarks>
    public static IReadOnlyDictionary<string, string> KeepSection(
        IReadOnlyDictionary<string, string> reading,
        IReadOnlyDictionary<string, string> inForce,
        string section)
    {
        Dictionary<string, string> kept = new(StringComparer.OrdinalIgnoreCase);

        foreach ((string key, string value) in reading)
        {
            if (!IsUnder(key, section))
            {
                kept[key] = value;
            }
        }

        foreach ((string key, string value) in inForce)
        {
            if (IsUnder(key, section))
            {
                kept[key] = value;
            }
        }

        return kept;
    }

    private static bool IsUnder(string key, string section) =>
        key.Equals(section, StringComparison.OrdinalIgnoreCase)
        || key.StartsWith(section + ConfigurationPath.KeyDelimiter, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// The differences, sorted by key: <c>key: 'old' -> 'new'</c>, <c>key: added 'new'</c>,
    /// <c>key: removed</c>. Empty when nothing changed — which happens, since a file watcher
    /// fires more than once per save.
    /// </summary>
    public static string Describe(IReadOnlyDictionary<string, string> before, IReadOnlyDictionary<string, string> after)
    {
        List<string> changes = [];

        foreach (string key in before.Keys.Union(after.Keys, StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase))
        {
            bool had = before.TryGetValue(key, out string? previous);
            bool has = after.TryGetValue(key, out string? current);

            if (had && has)
            {
                if (!string.Equals(previous, current, StringComparison.Ordinal))
                {
                    changes.Add($"{key}: {Quote(key, previous!)} -> {Quote(key, current!)}");
                }
            }
            else if (has)
            {
                changes.Add($"{key}: added {Quote(key, current!)}");
            }
            else
            {
                changes.Add($"{key}: removed");
            }
        }

        return string.Join("; ", changes);
    }

    /// <summary>Whether a key names something whose value must never be logged.</summary>
    public static bool IsSecret(string key) =>
        s_secretMarkers.Any(marker => key.Contains(marker, StringComparison.OrdinalIgnoreCase));

    private static string Quote(string key, string value) =>
        IsSecret(key) ? Redacted : string.Create(CultureInfo.InvariantCulture, $"'{value}'");
}
