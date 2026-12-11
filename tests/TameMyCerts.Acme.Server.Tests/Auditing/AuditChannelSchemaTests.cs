using System.Diagnostics.Tracing;
using System.Globalization;
using System.Text.RegularExpressions;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Auditing;

/// <summary>
/// The three statements of the schema are one: the domain's identifier schemes, the provider the
/// channels are registered from, and the documented tables that are the authority (ADR 0023). A
/// change to any of them fails here until the others follow — and, for the provider, until the
/// committed manifest is regenerated, which is the installer change ADR 0023 says it is.
/// </summary>
public sealed partial class AuditChannelSchemaTests
{
    [GeneratedRegex(@"^\|\s*(\d+)\s*\|\s*(\w+)\s*\|\s*(\d+)\s*\|\s*(\w+)\s*\|\s*([^|]+?)\s*\|\s*([^|]*?)\s*\|$", RegexOptions.Multiline)]
    private static partial Regex TableRow();

    /// <summary>A row of the Admin Events chapter's table: identifier, name, version, level, area, fields, Audit Event.</summary>
    [GeneratedRegex(@"^\|\s*(6\d{3})\s*\|\s*(\w+)\s*\|\s*(\d+)\s*\|\s*(\w+)\s*\|\s*(\w+)\s*\|\s*([^|]*?)\s*\|\s*([^|]*?)\s*\|$", RegexOptions.Multiline)]
    private static partial Regex AdminTableRow();

    /// <summary>An event the committed manifest declares for the Admin channel.</summary>
    [GeneratedRegex(@"<event value=""(\d+)"" [^>]*channel=""Admin""")]
    private static partial Regex ManifestAdminEvent();

    [Fact]
    public void The_provider_declares_exactly_the_events_of_the_scheme_with_the_same_fields_in_the_same_order()
    {
        Assert.Equal(AuditEvents.All.Select(definition => definition.Id), AuditChannelSchema.In(EventChannel.Operational).Select(declared => declared.Id));

        foreach (AuditEventDefinition definition in AuditEvents.All)
        {
            AuditChannelEvent declared = AuditChannelSchema.Find(definition.Id)!;

            Assert.Equal(definition.Name, declared.Name);
            Assert.Equal(definition.FieldNames, declared.FieldNames);
            Assert.Equal(Level(definition.Severity), declared.Level);
        }
    }

    [Fact]
    public void The_provider_declares_exactly_the_Admin_Events_of_the_scheme_in_the_Admin_channel_with_the_same_fields()
    {
        Assert.Equal(AdminEvents.All.Select(definition => definition.Id), AuditChannelSchema.In(EventChannel.Admin).Select(declared => declared.Id));
        Assert.Equal(AuditChannelSchema.Events.Count, AuditChannelSchema.In(EventChannel.Operational).Count + AuditChannelSchema.In(EventChannel.Admin).Count);

        foreach (AdminEventDefinition definition in AdminEvents.All)
        {
            AuditChannelEvent declared = AuditChannelSchema.Find(definition.Id)!;

            Assert.Equal(definition.Name, declared.Name);
            Assert.Equal(definition.FieldNames, declared.FieldNames);
            Assert.Equal(Level(definition.Level), declared.Level);
        }
    }

    [Fact]
    public void Every_Admin_Event_is_declared_after_every_Audit_Event_so_that_the_Operational_channel_keeps_the_top_keyword_bit()
    {
        // The manifest builder numbers the channels' keyword bits in the order the events first name
        // them; an Admin Event declared among the Audit Events would take the Operational channel's bit.
        int lastAudit = AuditChannelSchema.Events.ToList().FindLastIndex(declared => declared.Channel == EventChannel.Operational);
        int firstAdmin = AuditChannelSchema.Events.ToList().FindIndex(declared => declared.Channel == EventChannel.Admin);

        Assert.True(lastAudit < firstAdmin);
        Assert.All(AuditChannelSchema.In(EventChannel.Admin), declared => Assert.InRange(declared.Id, AdminEvents.FirstId, AdminEvents.LastId));
        Assert.All(AuditChannelSchema.In(EventChannel.Operational), declared => Assert.InRange(declared.Id, 1000, 5999));
    }

    [Fact]
    public void Every_Admin_Event_message_says_since_when_and_where_the_User_Guide_covers_it()
    {
        // The message contract (ADR 0009): an Admin Event stands on its own, because the Diagnostic
        // Log ships at Warning. Its message names the condition's start, its correlation, and the
        // chapter that says what to do.
        foreach (AuditChannelEvent declared in AuditChannelSchema.In(EventChannel.Admin))
        {
            Assert.Contains("{2}", declared.Message, StringComparison.Ordinal);
            Assert.Contains("{0}", declared.Message, StringComparison.Ordinal);
            Assert.Contains("chapter \"Admin Events\"", declared.Message, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Every_message_template_names_only_fields_the_event_carries()
    {
        foreach (AuditChannelEvent declared in AuditChannelSchema.Events)
        {
            IEnumerable<int> placeholders = Regex.Matches(declared.Message, @"\{(\d+)\}").Select(match => int.Parse(match.Groups[1].Value, CultureInfo.InvariantCulture));

            Assert.NotEmpty(placeholders);
            Assert.All(placeholders, index => Assert.InRange(index, 0, declared.FieldNames.Count - 1));
            Assert.Contains(0, placeholders);
        }
    }

    [Fact]
    public void The_committed_manifest_is_the_one_the_provider_generates()
    {
        // A change to the provider is an installer change (ADR 0023): the manifest has to be
        // regenerated, compiled and re-registered. Until build/Build-AuditChannel.ps1 has run,
        // this fails.
        string committed = File.ReadAllText(Path.Combine(WorkingTree.Root, "src", "TameMyCerts.Acme.Server", "AuditChannel", AuditChannel.ManifestFileName));
        string generated = AuditChannelManifest.Generate(AuditChannel.DefaultResourceLibraryPath);

        Assert.Equal(generated.ReplaceLineEndings(), committed.ReplaceLineEndings());
    }

    [Fact]
    public void The_committed_manifest_gives_every_event_its_family_as_keyword_and_task_and_declares_no_session_keywords()
    {
        string committed = File.ReadAllText(Path.Combine(WorkingTree.Root, "src", "TameMyCerts.Acme.Server", "AuditChannel", AuditChannel.ManifestFileName));
        string[] families = s_families;

        Assert.DoesNotContain("Session", committed);
        Assert.Equal(families, Regex.Matches(committed, @"<keyword name=""(\w+)""").Select(match => match.Groups[1].Value));

        foreach (AuditChannelEvent declared in AuditChannelSchema.Events)
        {
            string family = families[FamilyIndex(declared.Id)];

            Assert.Matches($"<event value=\"{declared.Id}\" [^>]*keywords=\"{family}\" task=\"{family}\" channel=\"{declared.Channel}\"", committed);
        }
    }

    [Fact]
    public void The_committed_manifest_declares_an_Operational_and_an_Admin_channel_both_enabled_with_the_pinned_provider_identifier()
    {
        string committed = File.ReadAllText(Path.Combine(WorkingTree.Root, "src", "TameMyCerts.Acme.Server", "AuditChannel", AuditChannel.ManifestFileName));

        Assert.Contains($"<provider name=\"{AuditChannel.ProviderName}\" guid=\"{{{AuditChannel.ProviderGuid}}}\"", committed);
        Assert.Contains($"<channel chid=\"Operational\" name=\"{AuditChannel.ChannelName}\" value=\"17\" type=\"Operational\" enabled=\"true\"/>", committed);
        Assert.Contains($"<channel chid=\"Admin\" name=\"{AuditChannel.AdminChannelName}\" value=\"16\" type=\"Admin\" enabled=\"true\"/>", committed);
        Assert.Equal(2, Regex.Count(committed, "<channel "));
        Assert.True(File.Exists(Path.Combine(WorkingTree.Root, "src", "TameMyCerts.Acme.Server", "AuditChannel", AuditChannel.ResourceLibraryFileName)));
    }

    [Fact]
    public void Every_event_that_carries_a_client_s_address_or_User_Agent_is_listed_on_the_data_protection_page()
    {
        WorkingTree.RequireGuideSources();

        string page = File.ReadAllText(Path.Combine(WorkingTree.Root, "docs", "operations", "data-protection.md"));
        string[] personal = [AuditFieldNames.SourceAddress, AuditFieldNames.UserAgent];

        AuditChannelEvent[] carrying = [.. AuditChannelSchema.Events.Where(declared => declared.FieldNames.Intersect(personal).Any())];

        Assert.NotEmpty(carrying);

        foreach (AuditChannelEvent declared in carrying)
        {
            Assert.True(
                page.Contains($"{declared.Id} (`{declared.Name}`)", StringComparison.Ordinal),
                $"Event {declared.Id} ({declared.Name}) carries personal data and data-protection.md does not list it.");
        }
    }

    [Fact]
    public void No_event_carries_contact_addresses()
    {
        // The audit trail is kept long, and the ACME Server stores no contact address anywhere.
        Assert.DoesNotContain(AuditChannelSchema.Events, declared => declared.FieldNames.Contains("Contacts"));
    }

    [Fact]
    public void The_documented_table_is_the_authority_and_matches_the_provider()
    {
        WorkingTree.RequireGuideSources();

        // Normalised: a Windows checkout under core.autocrlf has CRLF, and the row pattern ends at $.
        string document = File.ReadAllText(Path.Combine(WorkingTree.Root, "docs", "operations", "audit-events.md")).ReplaceLineEndings("\n");
        Dictionary<int, (string Name, int Version, string Severity, string Family, string Fields)> rows = TableRow().Matches(document)
            .ToDictionary(
                match => int.Parse(match.Groups[1].Value, CultureInfo.InvariantCulture),
                match => (match.Groups[2].Value, int.Parse(match.Groups[3].Value, CultureInfo.InvariantCulture), match.Groups[4].Value, match.Groups[5].Value, match.Groups[6].Value));

        Assert.NotEmpty(rows);

        foreach (AuditChannelEvent declared in AuditChannelSchema.In(EventChannel.Operational))
        {
            Assert.True(rows.TryGetValue(declared.Id, out (string Name, int Version, string Severity, string Family, string Fields) row), $"Event {declared.Id} is not documented.");
            Assert.Equal(declared.Name, row.Name);
            Assert.Equal(declared.Version, row.Version);
            Assert.Equal(Word(declared.Level), row.Severity);
            Assert.Equal(s_families[(declared.Id / 1000) - 1], row.Family);
            Assert.Equal(string.Join(", ", declared.FieldNames.Skip(AuditFieldNames.Envelope.Count)), row.Fields);
        }

        foreach (int documented in rows.Keys)
        {
            Assert.True(
                AuditChannelSchema.Find(documented) is { Channel: EventChannel.Operational } || AuditEvents.Retired.Contains(documented),
                $"Event {documented} is documented but neither declared nor retired.");
        }
    }

    [Fact]
    public void The_Admin_Events_chapter_lists_exactly_the_Admin_Events_the_manifest_declares_each_with_what_to_do()
    {
        // Every Admin Event is in the User Guide: an administrator reading one in Event Viewer finds
        // its condition and what to do there, and the message sends them to the chapter.
        WorkingTree.RequireGuideSources();

        const string chapter = "docs/operations/admin-events.md";
        string document = File.ReadAllText(Path.Combine(WorkingTree.Root, chapter)).ReplaceLineEndings("\n");
        string manifest = File.ReadAllText(Path.Combine(WorkingTree.Root, "src", "TameMyCerts.Acme.Server", "AuditChannel", AuditChannel.ManifestFileName));
        var rows = AdminTableRow().Matches(document)
            .ToDictionary(match => int.Parse(match.Groups[1].Value, CultureInfo.InvariantCulture));
        int[] declared = [.. ManifestAdminEvent().Matches(manifest).Select(match => int.Parse(match.Groups[1].Value, CultureInfo.InvariantCulture))];

        Assert.NotEmpty(declared);
        Assert.Equal(AuditChannelSchema.In(EventChannel.Admin).Select(entry => entry.Id), declared);

        foreach (int id in declared)
        {
            AuditChannelEvent entry = AuditChannelSchema.Find(id)!;

            Assert.True(rows.TryGetValue(id, out Match? row), $"{chapter} does not list Admin Event {id}, which the manifest declares.");
            Assert.Equal(entry.Name, row.Groups[2].Value);
            Assert.Equal(entry.Version, int.Parse(row.Groups[3].Value, CultureInfo.InvariantCulture));
            Assert.Equal(Word(entry.Level), row.Groups[4].Value);
            Assert.Equal(s_families[FamilyIndex(id)], row.Groups[5].Value);
            Assert.Equal(string.Join(", ", entry.FieldNames.Skip(AdminFieldNames.Envelope.Count)), row.Groups[6].Value);
            Assert.True(
                document.Contains($"**{id} {entry.Name}.**", StringComparison.Ordinal),
                $"{chapter} has no paragraph **{id} {entry.Name}.** saying what the condition is and what to do.");

            foreach (Match audit in Regex.Matches(row.Groups[7].Value, @"\d{4}"))
            {
                Assert.Contains(int.Parse(audit.Value, CultureInfo.InvariantCulture), AuditEvents.All.Select(definition => definition.Id));
            }
        }

        foreach (int documented in rows.Keys)
        {
            Assert.True(
                declared.Contains(documented) || AdminEvents.Retired.Contains(documented),
                $"{chapter} lists Admin Event {documented}, which the manifest does not declare and which is not retired.");
        }
    }

    [Fact]
    public void Each_paragraph_of_an_event_that_begins_a_condition_names_the_event_that_clears_it()
    {
        // An administrator reading a Warning or an Error learns from its paragraph what to watch for.
        WorkingTree.RequireGuideSources();

        const string chapter = "docs/operations/admin-events.md";
        string document = File.ReadAllText(Path.Combine(WorkingTree.Root, chapter)).ReplaceLineEndings("\n");

        foreach ((int raising, int clearing) in AdminEvents.ClearingOf)
        {
            AdminEventDefinition definition = AdminEvents.All.Single(candidate => candidate.Id == raising);
            string heading = $"**{raising} {definition.Name}.**";
            int start = document.IndexOf(heading, StringComparison.Ordinal);
            Assert.True(start >= 0, $"{chapter} has no paragraph {heading}");
            int end = document.IndexOf("\n\n", start, StringComparison.Ordinal);
            string paragraph = document[start..(end < 0 ? document.Length : end)];

            Assert.True(
                Regex.IsMatch(paragraph, $@"\b{clearing.ToString(CultureInfo.InvariantCulture)}\b"),
                $"{chapter}: the paragraph {heading} does not name {clearing}, the event that clears it.");
        }
    }

    private static readonly string[] s_families =
    [
        "Account", "Issuance", "Revocation", "Configuration", "Service",
        "CertificationAuthority", "ActiveDirectory", "Database", "ConfigurationAndStartup", "Validation",
        "SinksAndCertificates", "CertificatesAndClients",
    ];

    /// <summary>An Audit Event's family is its thousand, 1 to 5; an Admin Event's its area, 60 to 66, after them.</summary>
    private static int FamilyIndex(int id) => id >= AdminEvents.FirstId ? 5 + ((id / 100) - 60) : (id / 1000) - 1;

    private static EventLevel Level(AdminEventLevel level) => level switch
    {
        AdminEventLevel.Error => EventLevel.Error,
        AdminEventLevel.Warning => EventLevel.Warning,
        _ => EventLevel.Informational,
    };

    private static EventLevel Level(AuditEventSeverity severity) => severity switch
    {
        AuditEventSeverity.Error => EventLevel.Error,
        AuditEventSeverity.Warning => EventLevel.Warning,
        _ => EventLevel.Informational,
    };

    private static string Word(EventLevel level) => level switch
    {
        EventLevel.Error => "Error",
        EventLevel.Warning => "Warning",
        _ => "Information",
    };
}
