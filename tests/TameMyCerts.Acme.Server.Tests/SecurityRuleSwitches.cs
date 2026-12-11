using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;

namespace TameMyCerts.Acme.Server.Tests;

/// <summary>
/// Finds every way a file can switch off or lower one of the analyzers' security rules other than a
/// justified <c>[SuppressMessage("Security", ...)]</c> at the site (#1622): what
/// <see cref="SecurityAnalysisTests"/> holds the product's sources to.
/// </summary>
/// <remarks>
/// The security rules are CA2100 and every CA3xxx and CA5xxx rule. A file is read by its kind: C#
/// for the attribute and <c>#pragma warning disable</c>, MSBuild for <c>NoWarn</c>, the analysis mode
/// and the switches that turn the analyzers off, and an <c>.editorconfig</c> or <c>.globalconfig</c>
/// for severities. Text, not a compilation: the check runs over the committed files before anything
/// is built from them, and needs no package beyond the base class library.
/// </remarks>
public static partial class SecurityRuleSwitches
{
    private const string SecurityCategory = "Security";

    /// <summary>The severities that keep a rule failing the build, warnings being errors.</summary>
    private static readonly HashSet<string> s_failingSeverities = new(StringComparer.OrdinalIgnoreCase) { "warning", "error" };

    /// <summary>The MSBuild switches that take every analyzer, or the security category's settings, away when true.</summary>
    private static readonly string[] s_analyzerSwitches =
        ["RunAnalyzers", "RunAnalyzersDuringBuild", "EnableNETAnalyzers", "SkipGlobalAnalyzerConfigForPackage"];

    [GeneratedRegex(@"^CA(2100|3\d{3}|5\d{3})$", RegexOptions.IgnoreCase)]
    private static partial Regex SecurityRuleId();

    [GeneratedRegex(@"\bSuppressMessage(Attribute)?\s*\(")]
    private static partial Regex SuppressMessageStart();

    [GeneratedRegex(@"^\s*#\s*pragma\s+warning\s+disable\b(?<ids>.*)$")]
    private static partial Regex PragmaDisable();

    [GeneratedRegex(@"^\s*Justification\s*=(?<value>.*)$", RegexOptions.Singleline)]
    private static partial Regex JustificationArgument();

    [GeneratedRegex(
        @"^\s*(?<key>dotnet_diagnostic\.(?<id>[A-Za-z0-9_]+)\.severity|dotnet_analyzer_diagnostic\.category-(?<category>[^.\s]+)\.severity|dotnet_analyzer_diagnostic\.severity)\s*=\s*(?<severity>[A-Za-z]+)",
        RegexOptions.IgnoreCase)]
    private static partial Regex SeverityEntry();

    /// <summary>Whether an analyzer rule ID names one of the security rules.</summary>
    public static bool IsSecurityRule(string id) => SecurityRuleId().IsMatch(id.Trim());

    /// <summary>
    /// What in the file switches a security rule off or lowers it, one line per finding, each
    /// starting with the path and line; empty when nothing does. A file of a kind that cannot carry
    /// such a switch has none.
    /// </summary>
    /// <param name="path">The file's path, as the findings name it; its name and extension say its kind.</param>
    /// <param name="content">The file's text.</param>
    public static IReadOnlyList<string> Find(string path, string content)
    {
        string name = Path.GetFileName(path);
        string extension = Path.GetExtension(path);

        if (extension.Equals(".cs", StringComparison.OrdinalIgnoreCase))
        {
            return FindInCSharp(path, content);
        }

        if (extension is ".csproj" or ".props" or ".targets" or ".proj" or ".wixproj")
        {
            return FindInMSBuild(path, content);
        }

        if (name.Equals(".editorconfig", StringComparison.OrdinalIgnoreCase) || extension.Equals(".globalconfig", StringComparison.OrdinalIgnoreCase))
        {
            return FindInAnalyzerConfig(path, content);
        }

        return [];
    }

    private static List<string> FindInCSharp(string path, string content)
    {
        var text = CSharpText.Read(content);
        List<string> findings = [];

        foreach (Match match in SuppressMessageStart().Matches(content))
        {
            if (text.KindAt(match.Index) != CSharpText.Kind.Code)
            {
                continue;
            }

            List<(int Start, int End)> arguments = text.Arguments(match.Index + match.Length);
            string category = arguments.Count > 0 ? text.StringContent(arguments[0]) : string.Empty;
            string checkId = arguments.Count > 1 ? text.StringContent(arguments[1]).Split(':')[0] : string.Empty;

            if (!category.Contains(SecurityCategory, StringComparison.OrdinalIgnoreCase) && !IsSecurityRule(checkId))
            {
                continue;
            }

            if (!HasJustification(text, content, arguments))
            {
                findings.Add($"{path}:{text.LineOf(match.Index)}: the security suppression of {Named(checkId)} has no " +
                    "Justification written at the site; say why the behaviour is intended, and name the ADR that explains it.");
            }
        }

        string[] lines = content.Split('\n');
        int offset = 0;

        for (int index = 0; index < lines.Length; index++)
        {
            Match pragma = PragmaDisable().Match(lines[index]);

            if (pragma.Success && text.KindAt(offset + lines[index].IndexOf('#', StringComparison.Ordinal)) == CSharpText.Kind.Code)
            {
                string ids = pragma.Groups["ids"].Value.Split("//")[0];
                string[] named = ids.Split([',', ' ', '\t', '\r'], StringSplitOptions.RemoveEmptyEntries);

                if (named.Length == 0)
                {
                    findings.Add($"{path}:{index + 1}: #pragma warning disable without a rule switches off every rule, the security rules with it.");
                }

                foreach (string id in named.Where(IsSecurityRule))
                {
                    findings.Add($"{path}:{index + 1}: #pragma warning disable {id} switches a security rule off; " +
                        "suppress it with [SuppressMessage(\"Security\", ...)] and a Justification instead.");
                }
            }

            offset += lines[index].Length + 1;
        }

        return findings;
    }

    private static bool HasJustification(CSharpText text, string content, List<(int Start, int End)> arguments)
    {
        foreach ((int start, int end) in arguments.Skip(2))
        {
            Match justification = JustificationArgument().Match(content[start..end]);

            if (justification.Success)
            {
                (int Start, int End) value = (start + justification.Groups["value"].Index, end);

                // A string written at the site, nothing else: a constant defined elsewhere says nothing here.
                return text.StringContent(value).Trim().Length > 0 && text.IsOnlyStrings(value);
            }
        }

        return false;
    }

    private static List<string> FindInMSBuild(string path, string content)
    {
        var project = XDocument.Parse(content, LoadOptions.SetLineInfo);
        List<string> findings = [];

        foreach (XElement element in project.Descendants())
        {
            string property = element.Name.LocalName;
            string value = element.Value.Trim();
            int line = ((IXmlLineInfo)element).LineNumber;

            if (property is "NoWarn" or "WarningsNotAsErrors")
            {
                foreach (string id in value.Split([';', ','], StringSplitOptions.RemoveEmptyEntries).Select(id => id.Trim()).Where(IsSecurityRule))
                {
                    findings.Add($"{path}:{line}: {property} lists the security rule {id}; " +
                        "suppress it at its site with [SuppressMessage(\"Security\", ...)] and a Justification instead.");
                }
            }
            else if (property == "AnalysisModeSecurity" && !value.Equals("All", StringComparison.Ordinal))
            {
                findings.Add($"{path}:{line}: AnalysisModeSecurity is '{value}'; everything that ships builds with All.");
            }
            else if (property == "AnalysisLevelSecurity" && (value.Contains('-', StringComparison.Ordinal) || value.Equals("none", StringComparison.OrdinalIgnoreCase)))
            {
                findings.Add($"{path}:{line}: AnalysisLevelSecurity is '{value}'; a mode suffix or 'none' there overrides AnalysisModeSecurity.");
            }
            else if (s_analyzerSwitches.Contains(property) && value.Equals(property == "SkipGlobalAnalyzerConfigForPackage" ? "true" : "false", StringComparison.OrdinalIgnoreCase))
            {
                findings.Add($"{path}:{line}: {property} is '{value}', which switches the security rules off with the rest.");
            }
        }

        return findings;
    }

    private static List<string> FindInAnalyzerConfig(string path, string content)
    {
        List<string> findings = [];
        string[] lines = content.Split('\n');

        for (int index = 0; index < lines.Length; index++)
        {
            Match entry = SeverityEntry().Match(lines[index]);

            if (!entry.Success || s_failingSeverities.Contains(entry.Groups["severity"].Value))
            {
                continue;
            }

            string key = entry.Groups["key"].Value;
            bool lowersSecurity = entry.Groups["id"].Success
                ? IsSecurityRule(entry.Groups["id"].Value)
                : !entry.Groups["category"].Success || entry.Groups["category"].Value.Equals(SecurityCategory, StringComparison.OrdinalIgnoreCase);

            if (lowersSecurity)
            {
                findings.Add($"{path}:{index + 1}: {key} = {entry.Groups["severity"].Value} lowers a security rule below an error.");
            }
        }

        return findings;
    }

    private static string Named(string checkId) => checkId.Length > 0 ? checkId : "a rule";

    /// <summary>
    /// C# source with each character's kind known: code, comment or the inside of a literal, so that
    /// an attribute inside a comment or a string is not taken for one, and an argument list is split
    /// at its own commas.
    /// </summary>
    private sealed class CSharpText
    {
        private readonly string _content;
        private readonly Kind[] _kinds;

        private CSharpText(string content, Kind[] kinds)
        {
            _content = content;
            _kinds = kinds;
        }

        public enum Kind
        {
            Code,
            Comment,
            Delimiter,
            Literal,
        }

        public static CSharpText Read(string content)
        {
            var kinds = new Kind[content.Length];
            int position = 0;

            while (position < content.Length)
            {
                char current = content[position];
                char next = position + 1 < content.Length ? content[position + 1] : '\0';

                if (current == '/' && next == '/')
                {
                    position = Mark(kinds, position, content.IndexOf('\n', position) is int end and >= 0 ? end : content.Length, Kind.Comment);
                }
                else if (current == '/' && next == '*')
                {
                    int end = content.IndexOf("*/", position + 2, StringComparison.Ordinal);
                    position = Mark(kinds, position, end >= 0 ? end + 2 : content.Length, Kind.Comment);
                }
                else if (current == '"')
                {
                    position = ReadString(content, kinds, position);
                }
                else if (current == '\'')
                {
                    position = ReadQuoted(content, kinds, position, '\'');
                }
                else
                {
                    position++;
                }
            }

            return new CSharpText(content, kinds);
        }

        public Kind KindAt(int position) => position >= 0 && position < _kinds.Length ? _kinds[position] : Kind.Code;

        public int LineOf(int position) => _content.AsSpan(0, position).Count('\n') + 1;

        /// <summary>The arguments of the list whose opening parenthesis ends just before <paramref name="start"/>.</summary>
        public List<(int Start, int End)> Arguments(int start)
        {
            List<(int Start, int End)> arguments = [];
            int depth = 0;
            int argumentStart = start;

            for (int position = start; position < _content.Length; position++)
            {
                if (_kinds[position] != Kind.Code)
                {
                    continue;
                }

                char current = _content[position];

                if (current is '(' or '[' or '{')
                {
                    depth++;
                }
                else if (current is ')' or ']' or '}' && depth > 0)
                {
                    depth--;
                }
                else if (current == ')' || (current == ',' && depth == 0))
                {
                    arguments.Add((argumentStart, position));
                    argumentStart = position + 1;

                    if (current == ')')
                    {
                        break;
                    }
                }
            }

            return arguments;
        }

        /// <summary>The text inside the string literals of the span, concatenated.</summary>
        public string StringContent((int Start, int End) span) =>
            string.Concat(Enumerable.Range(span.Start, span.End - span.Start).Where(position => _kinds[position] == Kind.Literal).Select(position => _content[position]));

        /// <summary>Whether the span holds string literals joined by <c>+</c>, and nothing else outside them.</summary>
        public bool IsOnlyStrings((int Start, int End) span) =>
            Enumerable.Range(span.Start, span.End - span.Start)
                .Where(position => _kinds[position] == Kind.Code)
                .All(position => char.IsWhiteSpace(_content[position]) || _content[position] == '+');

        private static int Mark(Kind[] kinds, int start, int end, Kind kind)
        {
            Array.Fill(kinds, kind, start, end - start);

            return end;
        }

        /// <summary>A string literal: regular, verbatim, raw, any of them interpolated; its prefix counts as its delimiter.</summary>
        private static int ReadString(string content, Kind[] kinds, int quote)
        {
            int prefix = quote;
            bool verbatim = false;

            while (prefix > 0 && content[prefix - 1] is '@' or '$' && kinds[prefix - 1] == Kind.Code)
            {
                prefix--;
                verbatim |= content[prefix] == '@';
            }

            Mark(kinds, prefix, quote, Kind.Delimiter);

            int quotes = 0;

            while (quote + quotes < content.Length && content[quote + quotes] == '"')
            {
                quotes++;
            }

            if (quotes >= 3)
            {
                string fence = new('"', quotes);
                int close = content.IndexOf(fence, quote + quotes, StringComparison.Ordinal);
                int end = close >= 0 ? close : content.Length;
                Mark(kinds, quote, quote + quotes, Kind.Delimiter);
                Mark(kinds, quote + quotes, end, Kind.Literal);

                return Mark(kinds, end, Math.Min(content.Length, end + quotes), Kind.Delimiter);
            }

            if (!verbatim)
            {
                return ReadQuoted(content, kinds, quote, '"');
            }

            kinds[quote] = Kind.Delimiter;
            int position = quote + 1;

            while (position < content.Length)
            {
                if (content[position] == '"' && position + 1 < content.Length && content[position + 1] == '"')
                {
                    Mark(kinds, position, position + 2, Kind.Literal);
                    position += 2;
                }
                else if (content[position] == '"')
                {
                    kinds[position] = Kind.Delimiter;

                    return position + 1;
                }
                else
                {
                    kinds[position++] = Kind.Literal;
                }
            }

            return position;
        }

        /// <summary>A regular string or a character literal, which a backslash escapes and a line end closes.</summary>
        private static int ReadQuoted(string content, Kind[] kinds, int open, char quote)
        {
            kinds[open] = Kind.Delimiter;
            int position = open + 1;

            while (position < content.Length && content[position] != '\n')
            {
                if (content[position] == '\\' && position + 1 < content.Length)
                {
                    Mark(kinds, position, position + 2, Kind.Literal);
                    position += 2;
                }
                else if (content[position] == quote)
                {
                    kinds[position] = Kind.Delimiter;

                    return position + 1;
                }
                else
                {
                    kinds[position++] = Kind.Literal;
                }
            }

            return position;
        }
    }
}
