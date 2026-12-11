using System.Reflection;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Server.Composition;
using TameMyCerts.Acme.Server.Health;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Validation;

namespace TameMyCerts.Acme.Server.Tests.Documentation;

/// <summary>
/// The names monitoring and clients match on are the names the code writes: the challenge types,
/// the readiness warnings and members, the product's own problem types, the Audit Events and the
/// reasons a template is not served.
/// </summary>
public sealed partial class DocumentationTests
{
    private const string HealthGuide = "docs/operations/health.md";
    private const string AuditEventsGuide = "docs/operations/audit-events.md";

    /// <summary>A readiness warning's name where the code gives it: a selection warning's first argument, or a warning document's.</summary>
    [GeneratedRegex(@"(?:new TemplateSelectionWarning\(\s*|\bWarning = )""(?<name>[A-Za-z]+)""")]
    private static partial Regex ReadinessWarningInCode();

    private const string ProblemTypesHeading = "## Problem types";

    /// <summary>One of the product's own problem types, written out in full on a page of the guide.</summary>
    [GeneratedRegex(@"https://docs\.tamemycerts\.com/acme-server/problems/(?<name>[A-Za-z]+)")]
    private static partial Regex OwnProblemType();

    /// <summary>
    /// A row of the <c>Problem types</c> section: the type's name in backticks, as a span with an anchor
    /// (<c>[`name`]{#problem-name}</c>) or bare.
    /// </summary>
    [GeneratedRegex(@"^\|\s*(?:\[`(?<name>[A-Za-z]+)`\]\{#(?<anchor>[^}\s]+)\}|`(?<name>[A-Za-z]+)`)\s*\|", RegexOptions.Multiline)]
    private static partial Regex ProblemTypeRow();

    /// <summary>An Audit Event cited with its name after its number: <c>4001 `Name`</c>, <c>4001 (`Name`)</c>, <c>**4001 Name.**</c>.</summary>
    [GeneratedRegex(@"(?<!\d / )\b(?<id>[1-5]\d{3})(?! / \d),?\s+\(?`?(?<name>[A-Z][A-Za-z]+)")]
    private static partial Regex AuditEventNumberThenName();

    /// <summary>A pair of Audit Events cited together: <c>4000 / 4001 `Name` / `Name`</c>.</summary>
    [GeneratedRegex(@"\b(?<id>[1-5]\d{3}) / (?<id2>[1-5]\d{3}),?\s+`(?<name>[A-Z][A-Za-z]+)` / `(?<name2>[A-Z][A-Za-z]+)`")]
    private static partial Regex AuditEventPair();

    /// <summary>An Audit Event cited with its number after its name: <c>`Name` (4001)</c>, <c>`Name` (Audit Event 4001)</c>.</summary>
    [GeneratedRegex(@"`(?<name>[A-Z][A-Za-z]+)`,?\s+\((?:Audit Event |event )?(?<id>[1-5]\d{3})\b")]
    private static partial Regex AuditEventNameThenNumber();

    /// <summary>An Audit Event cited by number: <c>Audit Event 4001</c>, <c>events 1000</c>, <c>Event 2001</c>.</summary>
    [GeneratedRegex(@"\b(?:Audit Events?|[Ee]vents?) (?<id>\d{4})\b")]
    private static partial Regex AuditEventNumber();

    [Fact]
    public void Every_challenge_type_the_ACME_Server_implements_is_in_the_glossary_entry_for_Challenge()
    {
        WorkingTree.RequireGuideSources();

        ServiceCollection services = new();
        services.AddAcmeServer(new ConfigurationBuilder().Build());

        string[] implemented = [.. services
            .Select(descriptor => descriptor.ImplementationInstance)
            .OfType<ImplementedChallengeType>()
            .Select(type => type.Name)];
        string entry = GlossaryEntry("Challenge");

        Assert.NotEmpty(implemented);
        Assert.All(implemented, type => Assert.True(
            entry.Contains($"`{type}`", StringComparison.Ordinal),
            $"{Glossary}:{LineOf(Glossary, "Challenge")}: the entry for Challenge does not name `{type}`, which the ACME Server implements."));
    }

    [Fact]
    public void Every_readiness_warning_and_every_member_of_the_Readiness_Report_is_in_the_health_chapter()
    {
        WorkingTree.RequireGuideSources();

        string health = File.ReadAllText(Path.Combine(WorkingTree.Root, HealthGuide));

        string[] warnings = [.. Directory.EnumerateFiles(Path.Combine(WorkingTree.Root, "src"), "*.cs", SearchOption.AllDirectories)
            .SelectMany(file => ReadinessWarningInCode().Matches(File.ReadAllText(file)))
            .Select(match => match.Groups["name"].Value)
            .Distinct()];

        // Every member of every document the report is made of, as the wire spells it.
        string[] members = [.. typeof(ReadinessDocument).Assembly.GetTypes()
            .Where(type => type.Namespace == typeof(ReadinessDocument).Namespace)
            .SelectMany(type => type.GetProperties())
            .Select(property => property.GetCustomAttribute<JsonPropertyNameAttribute>()?.Name)
            .OfType<string>()
            .Distinct()];

        List<string> missing = [.. warnings.Where(name => !health.Contains($"`{name}`", StringComparison.Ordinal)).Select(name => $"the warning '{name}'")];
        missing.AddRange(members
            .Where(name => !health.Contains($"`{name}`", StringComparison.Ordinal) && !health.Contains($"`{name}[", StringComparison.Ordinal)
                && !health.Contains($".{name}`", StringComparison.Ordinal) && !health.Contains($".{name}.", StringComparison.Ordinal)
                && !health.Contains($"\"{name}\":", StringComparison.Ordinal))
            .Select(name => $"the member '{name}'"));

        Assert.True(warnings.Length >= 6, $"Only {warnings.Length} readiness warnings were found in the code.");
        Assert.True(members.Length >= 20, $"Only {members.Length} members of the Readiness Report were found.");
        Assert.True(missing.Count == 0, $"{HealthGuide} does not name {string.Join(", ", missing)}. Monitoring matches on these names, " +
            "so each is in the chapter, in backticks or in the example report.");
    }

    [Fact]
    public void The_Problem_types_section_lists_exactly_the_problem_types_the_ACME_Server_answers_with()
    {
        WorkingTree.RequireGuideSources();

        // Every constant but the two prefixes is a type, named by what follows its prefix.
        var inCode = typeof(AcmeProblemTypes).GetFields(BindingFlags.Public | BindingFlags.Static)
            .Where(field => field.IsLiteral
                && field.Name is not (nameof(AcmeProblemTypes.Prefix) or nameof(AcmeProblemTypes.StandardPrefix)))
            .Select(field => (string)field.GetRawConstantValue()!)
            .ToDictionary(
                type => type.StartsWith(AcmeProblemTypes.Prefix, StringComparison.Ordinal)
                    ? type[AcmeProblemTypes.Prefix.Length..]
                    : type[AcmeProblemTypes.StandardPrefix.Length..],
                type => type.StartsWith(AcmeProblemTypes.Prefix, StringComparison.Ordinal),
                StringComparer.Ordinal);

        string text = File.ReadAllText(Path.Combine(WorkingTree.Root, TechnicalReference)).ReplaceLineEndings("\n");
        int start = text.IndexOf($"\n{ProblemTypesHeading}\n", StringComparison.Ordinal);

        Assert.True(start >= 0, $"{TechnicalReference} has no section '{ProblemTypesHeading}'.");

        int end = text.IndexOf("\n## ", start + 1, StringComparison.Ordinal);
        string section = text[start..(end < 0 ? text.Length : end)];

        List<string> faults = [];
        HashSet<string> rows = new(StringComparer.Ordinal);

        foreach (Match row in ProblemTypeRow().Matches(section))
        {
            string name = row.Groups["name"].Value;
            string where = $"{TechnicalReference}:{LineAt(text, start + row.Index)}";

            if (!rows.Add(name))
            {
                faults.Add($"{where}: lists '{name}' a second time.");
            }

            if (!inCode.TryGetValue(name, out bool own))
            {
                faults.Add($"{where}: lists '{name}', which is no constant of {nameof(AcmeProblemTypes)}: the ACME Server never answers with it.");
                continue;
            }

            // The documentation website forwards each of the product's own types to this anchor.
            string expected = $"problem-{name}";

            if (own && row.Groups["anchor"].Value != expected)
            {
                faults.Add($"{where}: the row of '{name}', one of the ACME Server's own types, needs the anchor '{{#{expected}}}'.");
            }
            else if (!own && row.Groups["anchor"].Success)
            {
                faults.Add($"{where}: the row of '{name}', a type of the ACME standards, has an anchor; only the ACME Server's own types have one.");
            }
        }

        faults.AddRange(inCode.Keys.Except(rows).Order(StringComparer.Ordinal)
            .Select(name => $"{TechnicalReference}: the section '{ProblemTypesHeading}' has no row for '{name}', which the ACME Server answers with."));

        Assert.True(inCode.Count(type => type.Value) >= 8, $"Only {inCode.Count(type => type.Value)} of the ACME Server's own problem types were found.");
        Assert.True(faults.Count == 0, string.Join('\n', faults));
    }

    [Fact]
    public void Every_problem_type_of_the_ACME_Server_s_own_the_User_Guide_writes_out_is_one_it_answers_with()
    {
        WorkingTree.RequireGuideSources();

        HashSet<string> inCode = [.. typeof(AcmeProblemTypes).GetFields(BindingFlags.Public | BindingFlags.Static)
            .Where(field => field.IsLiteral && field.Name != nameof(AcmeProblemTypes.Prefix))
            .Select(field => (string)field.GetRawConstantValue()!)
            .Where(type => type.StartsWith(AcmeProblemTypes.Prefix, StringComparison.Ordinal))];

        List<string> faults = [];

        foreach (string document in GuidePages())
        {
            string text = File.ReadAllText(document);

            faults.AddRange(OwnProblemType().Matches(text)
                .Where(type => !inCode.Contains(type.Value))
                .Select(type => $"{Relative(document)}:{LineAt(text, type.Index)}: writes '{type.Value}', which the ACME Server never answers with."));

            // The product's types were URNs before the first release; none may come back.
            if (text.Contains("urn:tamemycerts", StringComparison.OrdinalIgnoreCase))
            {
                faults.Add($"{Relative(document)}: names a 'urn:tamemycerts' problem type; the ACME Server's own types are under '{AcmeProblemTypes.Prefix}'.");
            }
        }

        Assert.NotEmpty(inCode);
        Assert.True(faults.Count == 0, string.Join('\n', faults));
    }

    [Fact]
    public void Every_Audit_Event_the_User_Guide_cites_is_one_the_ACME_Server_writes_under_that_number_and_name()
    {
        WorkingTree.RequireGuideSources();

        var names = AuditEvents.All.ToDictionary(definition => definition.Id, definition => definition.Name);
        var ids = AuditEvents.All.ToDictionary(definition => definition.Name, definition => definition.Id, StringComparer.Ordinal);
        List<string> faults = [];
        int citations = 0;

        foreach (string document in GuidePages().Append(Path.Combine(WorkingTree.Root, "CHANGELOG.md")))
        {
            string text = File.ReadAllText(document);

            IEnumerable<(string Id, string Name, int Index)> named = AuditEventNumberThenName().Matches(text)
                .Concat(AuditEventNameThenNumber().Matches(text))
                .Select(match => (match.Groups["id"].Value, match.Groups["name"].Value, match.Index))
                .Concat(AuditEventPair().Matches(text).SelectMany(match => new[]
                {
                    (match.Groups["id"].Value, match.Groups["name"].Value, match.Index),
                    (match.Groups["id2"].Value, match.Groups["name2"].Value, match.Index),
                }));

            foreach ((string number, string name, int index) in named)
            {
                int id = int.Parse(number, System.Globalization.CultureInfo.InvariantCulture);

                // A number beside some other name (a field, a setting) is not an Audit Event citation.
                if (!ids.TryGetValue(name, out int actual))
                {
                    continue;
                }

                citations++;

                if (actual != id)
                {
                    faults.Add($"{Relative(document)}:{LineAt(text, index)}: cites {id} as {name}, which is Audit Event {actual}" +
                        (names.TryGetValue(id, out string? other) ? $"; {id} is {other}." : "."));
                }
            }

            foreach (Match citation in AuditEventNumber().Matches(text))
            {
                int id = int.Parse(citation.Groups["id"].Value, System.Globalization.CultureInfo.InvariantCulture);

                citations++;

                // "Admin Event 6500" reads as a citation of event 6500 too, and is one, of the Admin channel.
                if (!names.ContainsKey(id) && !AuditEvents.Retired.Contains(id)
                    && !AdminEvents.All.Any(definition => definition.Id == id) && !AdminEvents.Retired.Contains(id))
                {
                    faults.Add($"{Relative(document)}:{LineAt(text, citation.Index)}: cites Audit Event {id}, which the ACME Server does not write.");
                }
            }
        }

        Assert.True(citations >= 60, $"Only {citations} Audit Event citations were found in the User Guide.");
        Assert.True(faults.Count == 0, string.Join('\n', faults) + $"\nThe Audit Events are listed in {AuditEventsGuide}.");
    }

    [Fact]
    public void The_reasons_Audit_Event_4001_names_are_exactly_the_servability_defects()
    {
        WorkingTree.RequireGuideSources();

        string text = File.ReadAllText(Path.Combine(WorkingTree.Root, AuditEventsGuide)).ReplaceLineEndings("\n");
        int start = text.IndexOf("**4001 ", StringComparison.Ordinal);

        Assert.True(start >= 0, $"{AuditEventsGuide} no longer has a paragraph for Audit Event 4001.");

        int end = text.IndexOf("\n\n", start, StringComparison.Ordinal);
        string paragraph = text[start..end];

        // The paragraph's backticked words are the field it describes, the reasons and the pages it points to.
        HashSet<string> named = [.. Backticked().Matches(paragraph)
            .Select(match => match.Groups[1].Value)
            .Where(word => word != "Reason" && !word.EndsWith(".md", StringComparison.Ordinal))];
        HashSet<string> defects = [.. Enum.GetNames<ServabilityDefect>()];

        Assert.True(
            named.SetEquals(defects),
            $"{AuditEventsGuide}:{LineAt(text, start)}: the 4001 paragraph names the reasons [{string.Join(", ", named.Order(StringComparer.Ordinal))}]. " +
            $"Missing: [{string.Join(", ", defects.Except(named))}]; not a servability defect: [{string.Join(", ", named.Except(defects))}].");
    }

    /// <summary>The text of a glossary entry: its term line and the definition below it, up to the next term.</summary>
    private static string GlossaryEntry(string term)
    {
        string[] lines = File.ReadAllLines(Path.Combine(WorkingTree.Root, Glossary));
        int at = Array.IndexOf(lines, term);

        Assert.True(at >= 0, $"{Glossary} has no entry for {term}.");

        return string.Join('\n', lines.Skip(at).Take(1).Concat(lines.Skip(at + 1)
            .TakeWhile(line => line.Length == 0 || line.StartsWith(' ') || line.StartsWith(':'))));
    }
}
