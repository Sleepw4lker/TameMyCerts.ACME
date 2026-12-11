using System.Text.Json;
using System.Text.Json.Nodes;
using TameMyCerts.Acme.Validation;

namespace TameMyCerts.Acme.Deployment;

/// <summary>
/// Writes the settings a deployment has of its own — the canonical base URL, the connection string,
/// where the Diagnostic Log goes — into a settings file the installer owns.
/// </summary>
/// <remarks>
/// <para>
/// Never into the shipped <c>appsettings.json</c>. That file is part of the payload, so an upgrade
/// replaces it, and anything an administrator or an earlier install had put there would be gone
/// without a word. The file written here is the environment overlay beside it, which no upgrade
/// touches: defaults ship and are replaced, the deployment's own values stay.
/// </para>
/// <para>
/// What is there already is kept. The installer writes the few values it knows; everything an
/// administrator has changed by hand in the same file survives being written to again, because an
/// upgrade runs this step exactly as the first install did.
/// </para>
/// </remarks>
public static class SettingsFile
{
    /// <summary>
    /// The overlay the ACME Server reads after <c>appsettings.json</c>. Named for the environment,
    /// which under IIS is Production unless somebody has deliberately set another one.
    /// </summary>
    public const string FileName = "appsettings.Production.json";

    /// <summary>The setting of the Challenge Offer, which a new file states as every single-use challenge type (ADR 0053).</summary>
    public const string OfferedChallengeTypesKey =
        $"{ValidationOptions.SectionName}:{nameof(ValidationOptions.OfferedChallengeTypes)}";

    /// <summary>
    /// Every challenge type the build implements less those that create a standing authorization:
    /// what a missing offer means (ADR 0053), written out, in Validation's own spelling.
    /// </summary>
    private static readonly string[] s_initialOffer =
    [
        .. new[]
        {
            Dns01ChallengeValidator.ChallengeType,
            Http01ChallengeValidator.ChallengeType,
            TlsAlpn01ChallengeValidator.ChallengeType,
            DnsPersist01ChallengeValidator.ChallengeType,
        }.Except(ValidationOptions.StandingAuthorizationChallengeTypes, StringComparer.Ordinal),
    ];

    private static readonly JsonSerializerOptions s_formatting = new() { WriteIndented = true };

    /// <summary>
    /// What the ACME Server's configuration provider accepts in a JSON settings file, and so what an
    /// administrator may have written there: comments, and a comma after the last member.
    /// </summary>
    private static readonly JsonDocumentOptions s_reading = new()
    {
        CommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
    };

    /// <summary>
    /// Merges the values into the file, and leaves it untouched, comments and all, when it already
    /// holds every one of them. A file that is not there is created, stating the Challenge Offer as
    /// well: which challenge types to offer is each deployment's decision against what its network
    /// allows, so the file starts out saying it, and the offer is never written again (ADR 0053).
    /// </summary>
    /// <remarks>
    /// An upgrade or a repair given the same connection string again writes nothing, so a file an
    /// administrator annotated keeps its comments, and an offer edited or deleted stays as it is. A
    /// write that does change a value cannot keep the comments: the file is written from its parsed
    /// form, which has none.
    /// </remarks>
    public static void Write(string path, IReadOnlyDictionary<string, string> values, TextWriter output)
    {
        bool creating = !File.Exists(path);
        JsonObject root = Parse(creating ? string.Empty : File.ReadAllText(path), path);

        if (values.All(setting => Holds(root, setting.Key, setting.Value)))
        {
            output.WriteLine($"{path} already holds {string.Join(", ", values.Keys)}; it was left as it was.");

            return;
        }

        File.WriteAllText(path, Apply(root, values, creating));

        IEnumerable<string> written = creating ? values.Keys.Append(OfferedChallengeTypesKey) : values.Keys;
        output.WriteLine($"Wrote {string.Join(", ", written)} to {path}.");
    }

    /// <summary>
    /// The file's new content: what it said, with these settings set. Keys are the configuration
    /// paths the ACME Server reads, colon-separated, and become nested objects the way the
    /// configuration binder expects them.
    /// </summary>
    public static string Merge(string json, IReadOnlyDictionary<string, string> values) =>
        Apply(Parse(json, "The settings file"), values);

    private static bool Holds(JsonObject root, string key, string value) =>
        Setting(root, key.Split(':')) is { } setting
        && setting.Section[setting.Name] is JsonValue held
        && held.TryGetValue(out string? text)
        && string.Equals(text, value, StringComparison.Ordinal);

    private static string Apply(JsonObject root, IReadOnlyDictionary<string, string> values, bool creating = false)
    {
        foreach ((string key, string value) in values)
        {
            string[] path = key.Split(':');

            if (Setting(root, path) is { } existing)
            {
                // Replaced where it stands, in the administrator's spelling: written again beside it
                // in the installer's, the configuration provider would refuse the file.
                existing.Section[existing.Name] = value;
                continue;
            }

            JsonObject parent = root;

            foreach (string segment in path[..^1])
            {
                parent = Section(parent, segment);
            }

            parent[path[^1]] = value;
        }

        if (creating)
        {
            string[] offer = OfferedChallengeTypesKey.Split(':');
            Section(Section(root, offer[0]), offer[1])[offer[2]] = new JsonArray([.. s_initialOffer.Select(type => JsonValue.Create(type))]);
        }

        return root.ToJsonString(s_formatting) + Environment.NewLine;
    }

    /// <summary>
    /// The value the file holds for a configuration path, or nothing when the file, the path or a
    /// value there is missing. Read by the verbs that need the connection string a repair or an
    /// upgrade is not given again.
    /// </summary>
    public static string? Find(string path, string key)
    {
        if (!File.Exists(path))
        {
            return null;
        }

        JsonNode? node = Setting(Parse(File.ReadAllText(path), path), key.Split(':')) is { } setting
            ? setting.Section[setting.Name]
            : null;

        return node is JsonValue value && value.TryGetValue(out string? found) && found.Length > 0 ? found : null;
    }

    /// <summary>
    /// Where the file sets a configuration path, matched the way the configuration system matches
    /// it: every section and key in any case. Two spellings of a section are one section to the
    /// ACME Server, so both are searched; two spellings of the setting itself make a file the
    /// configuration provider refuses, and the installer refuses it too rather than guess.
    /// </summary>
    private static (JsonObject Section, string Name)? Setting(JsonObject root, string[] path)
    {
        List<(JsonObject Section, string Path)> sections = [(root, string.Empty)];

        foreach (string segment in path[..^1])
        {
            sections =
            [
                .. from section in sections
                   from property in Matching(section.Section, segment)
                   let child = property.Value as JsonObject
                   where child is not null
                   select (child, section.Path + property.Key + ":"),
            ];
        }

        (JsonObject Section, string Name, string Path)[] settings =
        [
            .. from section in sections
               from property in Matching(section.Section, path[^1])
               select (section.Section, property.Key, section.Path + property.Key),
        ];

        return settings switch
        {
            [] => null,
            [var only] => (only.Section, only.Name),
            _ => throw new InvalidOperationException(
                $"The settings file sets {string.Join(":", path)} more than once, as {string.Join(" and ", settings.Select(setting => setting.Path))}. "
                + "Configuration keys do not distinguish case, so the ACME Server refuses this file too; keep one of them."),
        };
    }

    /// <summary>
    /// The section of this name in whatever spelling the file has it, or a new one in the
    /// installer's spelling.
    /// </summary>
    private static JsonObject Section(JsonObject parent, string name)
    {
        KeyValuePair<string, JsonNode?>[] matches = [.. Matching(parent, name)];

        if (matches.Select(match => match.Value).OfType<JsonObject>().FirstOrDefault() is { } section)
        {
            return section;
        }

        // A settings file whose shape has drifted — a value where an object belongs — is replaced
        // along this path rather than refused: the installer has to be able to finish, and what it
        // is writing is the only statement of these values that counts.
        JsonObject created = [];
        parent[matches.Length > 0 ? matches[0].Key : name] = created;
        return created;
    }

    private static IEnumerable<KeyValuePair<string, JsonNode?>> Matching(JsonObject section, string name) =>
        section.Where(property => string.Equals(property.Key, name, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// The file's content as an object, read as leniently as the ACME Server reads it. What neither
    /// can read is refused with the file, the line and the position, because the installer's own
    /// error says only which step failed.
    /// </summary>
    private static JsonObject Parse(string json, string file)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return [];
        }

        JsonNode? root;

        try
        {
            root = JsonNode.Parse(json, documentOptions: s_reading);
        }
        catch (JsonException unreadable)
        {
            throw new InvalidOperationException(
                $"{file} is not valid JSON at line {unreadable.LineNumber.GetValueOrDefault() + 1}, position {unreadable.BytePositionInLine.GetValueOrDefault() + 1}: "
                + $"{unreadable.Message} Correct it and run the step again.",
                unreadable);
        }

        // Anything that is not an object is a file nobody meant to write; saying so is better than
        // silently discarding whatever it was.
        return root as JsonObject ?? throw new InvalidOperationException($"{file} does not hold a JSON object.");
    }
}
