using System.Globalization;
using System.Reflection;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Configuration;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.RateLimiting;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Documentation;

/// <summary>
/// The rate limits the technical reference lists, and the number it and the start event's
/// description give, are the limits the ACME Server has.
/// </summary>
public sealed partial class DocumentationTests
{
    private const string TechnicalReference = "docs/operations/technical-reference.md";

    /// <summary>The numbers the guide writes as words.</summary>
    private static readonly string[] s_numberWords =
        ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve", "thirteen", "fourteen", "fifteen"];

    /// <summary>A row of the rate-limit table: the backticked limit, what it is counted against, its default.</summary>
    [GeneratedRegex(@"^\|\s*`(?<limit>[A-Za-z]+)`\s*\|[^|]*\|\s*(?<default>[^|]*?)\s*\|", RegexOptions.Multiline)]
    private static partial Regex RateLimitRow();

    /// <summary>The count the technical reference opens its rate limiting section with.</summary>
    [GeneratedRegex(@"^There are (?<count>[a-z]+) limits\.", RegexOptions.Multiline)]
    private static partial Regex RateLimitCount();

    /// <summary>The count of rate limits the description of Audit Event 5000 gives.</summary>
    [GeneratedRegex(@"each of the (?<count>[a-z]+) rate limits")]
    private static partial Regex StartEventRateLimitCount();

    [Fact]
    public void The_rate_limit_table_has_one_row_per_limit_with_its_default_and_the_count_it_states()
    {
        WorkingTree.RequireGuideSources();

        string text = File.ReadAllText(Path.Combine(WorkingTree.Root, TechnicalReference));
        int section = text.IndexOf("\n## Rate limiting", StringComparison.Ordinal);

        Assert.True(section >= 0, $"{TechnicalReference} has no section 'Rate limiting'.");

        int table = text.IndexOf("| Limit |", section, StringComparison.Ordinal);
        int end = text.IndexOf("\n\n", table, StringComparison.Ordinal);
        MatchCollection rows = RateLimitRow().Matches(text[table..end]);
        Dictionary<string, (int PermitLimit, TimeSpan Window)> limits = RateLimits();
        List<string> faults = [];

        foreach (Match row in rows)
        {
            string limit = row.Groups["limit"].Value;
            int line = LineAt(text, table + row.Index);

            if (!limits.TryGetValue(limit, out (int PermitLimit, TimeSpan Window) configured))
            {
                faults.Add($"{TechnicalReference}:{line}: lists the limit {limit}, which {nameof(RateLimitingOptions)} does not have.");
            }
            else if (row.Groups["default"].Value != $"{configured.PermitLimit} / {WindowPhrase(configured.Window)}")
            {
                faults.Add($"{TechnicalReference}:{line}: gives {limit} the default '{row.Groups["default"].Value}', but it is " +
                    $"'{configured.PermitLimit} / {WindowPhrase(configured.Window)}'.");
            }
        }

        string[] listed = [.. rows.Select(row => row.Groups["limit"].Value)];

        faults.AddRange(limits.Keys.Except(listed).Select(limit => $"{TechnicalReference}:{LineAt(text, table)}: the rate-limit table has no row for {limit}."));

        Match count = RateLimitCount().Match(text, section);

        if (!count.Success || Array.IndexOf(s_numberWords, count.Groups["count"].Value) != limits.Count)
        {
            faults.Add($"{TechnicalReference}:{LineAt(text, count.Success ? count.Index : section)}: the section does not open with " +
                $"'There are {s_numberWords[limits.Count]} limits.'");
        }

        Assert.True(faults.Count == 0, string.Join('\n', faults));
    }

    [Fact]
    public void The_description_of_Audit_Event_5000_gives_the_number_of_rate_limits_the_event_states()
    {
        WorkingTree.RequireGuideSources();

        int stated = ServiceLifecycleAuditor.Summarize(new ConfigurationBuilder().Build())
            .Split("; ")
            .Count(setting => setting.StartsWith("RateLimiting:", StringComparison.Ordinal) && !setting.StartsWith("RateLimiting:Enabled=", StringComparison.Ordinal));
        string text = File.ReadAllText(Path.Combine(WorkingTree.Root, AuditEventsGuide));
        Match count = StartEventRateLimitCount().Match(text);

        Assert.True(count.Success, $"{AuditEventsGuide} no longer says how many rate limits Audit Event 5000 states, in words this test finds.");
        Assert.True(
            Array.IndexOf(s_numberWords, count.Groups["count"].Value) == stated,
            $"{AuditEventsGuide}:{LineAt(text, count.Index)}: says Audit Event 5000 states {count.Groups["count"].Value} rate limits, but it states {stated}.");
        Assert.Equal(RateLimits().Count, stated);
    }

    /// <summary>Every limit of <see cref="RateLimitingOptions"/>, with its default permit limit (or count) and window.</summary>
    private static Dictionary<string, (int PermitLimit, TimeSpan Window)> RateLimits()
    {
        RateLimitingOptions options = new();

        return typeof(RateLimitingOptions).GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .Where(property => property.PropertyType.IsClass && property.PropertyType != typeof(string))
            .ToDictionary(property => property.Name, property => property.GetValue(options) switch
            {
                RateLimitPolicyOptions policy => (policy.PermitLimit, policy.Window),
                DuplicateCertificateLimitOptions duplicate => (duplicate.Count, duplicate.Window),
                var other => throw new InvalidOperationException($"The limit {property.Name} is a {other!.GetType().Name}, which this test does not know."),
            });
    }

    /// <summary>A window as the table gives it: <c>min</c>, <c>hour</c>, <c>day</c>, or a number of hours or days.</summary>
    private static string WindowPhrase(TimeSpan window) => window switch
    {
        _ when window == TimeSpan.FromMinutes(1) => "min",
        _ when window == TimeSpan.FromHours(1) => "hour",
        _ when window == TimeSpan.FromDays(1) => "day",
        _ when window.TotalDays % 1 == 0 => $"{window.TotalDays.ToString(CultureInfo.InvariantCulture)} days",
        _ => $"{window.TotalHours.ToString(CultureInfo.InvariantCulture)} hours",
    };
}
