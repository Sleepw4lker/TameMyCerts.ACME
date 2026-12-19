using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Documentation;

/// <summary>
/// The documentation an administrator acts on is held to the code, the way the audit event table
/// is (<see cref="Auditing.AuditChannelSchemaTests"/>): a setting that changes, a target client
/// that is added, a document that moves, all fail here until the documentation follows.
/// </summary>
/// <remarks>
/// These are the claims that rot silently and expensively. A default that has drifted is worse
/// than an undocumented one, because it is believed; an onboarding page missing for a client the
/// interoperability tier proves is a client nobody can adopt; and a reference to a document that
/// has moved is found by a reader, never by a build.
/// </remarks>
public sealed partial class DocumentationTests
{
    private const string ConfigurationReference = "docs/operations/configuration.md";
    private const string ClientDirectory = "docs/clients";
    private const string ShippedSettings = "src/TameMyCerts.Acme.Server/appsettings.json";
    private const string Glossary = "docs/operations/glossary.md";
    private const string TechnicalFindings = "docs/findings/technical-findings.md";

    /// <summary>
    /// The extensions a backticked path is resolved for. A whitelist rather than "anything with a
    /// dot", because the client pages name files that are not this working tree's — a trust store's
    /// <c>ca-certificates.crt</c>, a client's <c>settings.json</c> — and those must not be looked
    /// for here.
    /// </summary>
    private static readonly string[] s_checkedExtensions =
        [".md", ".ps1", ".psm1", ".json", ".cs", ".csproj", ".man", ".dll", ".yml"];

    /// <summary>What the GitHub snapshot leaves out of the paths this documentation names.</summary>
    private static readonly string[] s_unpublishedPrefixes =
    [
        "docs/", ".forgejo/", ".gitea/", ".claude/",
        "tests/Lab/", "tests/Interoperability/", "tests/LoadDriver/", "tests/TameMyCerts.Acme.LoadDriver.Tests/",
        "tests/Installer/", "tests/AuditChannel/", "tests/PesterRun/",
        "build/Update-InteroperabilityPins.ps1", "build/Test-PackageText.ps1"
    ];

    /// <summary>
    /// The characters the User Guide may hold besides ASCII and letters, and the names a failure gives the
    /// characters it most likely shows: one file, which the check of the built HTML page in the manual job
    /// (build/Test-UserGuideCharacters.mjs) reads as well, so that the sources and the page are held to one list.
    /// </summary>
    private const string GuideCharacters = "build/user-guide-characters.json";

    /// <summary>
    /// The characters PKI-Blog allows besides ASCII and letters: section, copyright, registered, trade
    /// mark, degree and euro sign.
    /// </summary>
    private static readonly HashSet<int> s_allowedSymbols = [.. CharacterTable("allowedSymbols").Keys];

    /// <summary>
    /// The files the ASCII punctuation rule covers besides the guide's pages: the changelog appendix, the
    /// guide's own texts, and the documents published with every release, the issue forms among them.
    /// </summary>
    private static readonly string[] s_publishedBesideTheGuidePages =
    [
        "CHANGELOG.md", "build/user-guide.yaml", "README.md", "SECURITY.md", "docs/contributing.md",
        ".github/ISSUE_TEMPLATE/bug_report.yml", ".github/ISSUE_TEMPLATE/config.yml"
    ];

    /// <summary>The names of the characters a failure most likely shows; any other is shown by its code point.</summary>
    private static readonly Dictionary<int, string> s_characterNames = CharacterTable("names");

    /// <summary>A row of a settings table: a backticked key, then the default, then the prose.</summary>
    [GeneratedRegex(@"^\|\s*`([^`]+)`\s*\|\s*([^|]*?)\s*\|", RegexOptions.Multiline)]
    private static partial Regex SettingRow();

    /// <summary>Anything in backticks, which is how this documentation names a file (never a link).</summary>
    [GeneratedRegex(@"`([^`\r\n]+)`")]
    private static partial Regex Backticked();

    /// <summary>A path with no placeholder in it: what could name a file in this working tree.</summary>
    [GeneratedRegex(@"^\.?/?[A-Za-z0-9._/-]+$")]
    private static partial Regex PathLike();

    /// <summary>A term of the domain language as <c>CONTEXT.md</c> defines it: <c>**Term**:</c> on a line of its own.</summary>
    [GeneratedRegex(@"^\*\*([^*\r\n]+)\*\*:\r?$", RegexOptions.Multiline)]
    private static partial Regex ContextTerm();

    /// <summary>
    /// A term the glossary defines: a line of its own, followed by its definition's <c>:</c> line. It
    /// may start in lower case, as an abbreviation such as gMSA does.
    /// </summary>
    [GeneratedRegex(@"^([A-Za-z][^\r\n]*)\r?\n:\s", RegexOptions.Multiline)]
    private static partial Regex GlossaryTerm();

    /// <summary>The script that builds the User Guide, whose FILES list is the guide's pages in order.</summary>
    private const string ManualScript = "build/Build-Manual.sh";

    /// <summary>The FILES list of <see cref="ManualScript"/>: one path per line, up to the closing quote.</summary>
    [GeneratedRegex("^FILES=\"\\r?\\n(.*?)^\"", RegexOptions.Multiline | RegexOptions.Singleline)]
    private static partial Regex ManualFiles();

    /// <summary>The quick start, which installs with <see cref="InstallTemplate"/> alone.</summary>
    private const string QuickStart = "docs/operations/quick-start.md";

    /// <summary>The installation template every release carries beside the package.</summary>
    private const string InstallTemplate = "src/TameMyCerts.Acme.Installer/Install-AcmeServer.cmd";

    /// <summary>A <c>set</c> line naming an upper-case value, in use or commented out in the template.</summary>
    [GeneratedRegex(@"^\s*(?:rem )?set ""([A-Z]+)=", RegexOptions.Multiline)]
    private static partial Regex TemplateSetLine();

    /// <summary>A property the package declares.</summary>
    [GeneratedRegex(@"<Property Id=""([A-Z_]+)""")]
    private static partial Regex PackageProperty();

    [Fact]
    public void Every_value_of_the_installation_template_the_quick_start_names_is_in_the_template()
    {
        WorkingTree.RequireGuideSources();

        string quickStart = File.ReadAllText(Path.Combine(WorkingTree.Root, QuickStart));
        string template = File.ReadAllText(Path.Combine(WorkingTree.Root, InstallTemplate));
        HashSet<string> declared = [.. PackageProperty()
            .Matches(File.ReadAllText(Path.Combine(WorkingTree.Root, "src/TameMyCerts.Acme.Installer/Package.wxs")))
            .Select(match => match.Groups[1].Value)];

        // What the quick start tells the reader to set, and any package property it names in prose.
        string[] named = [.. TemplateSetLine().Matches(quickStart).Select(match => match.Groups[1].Value)
            .Concat(Backticked().Matches(quickStart).Select(match => match.Groups[1].Value).Where(declared.Contains))
            .Distinct()];
        HashSet<string> inTemplate = [.. TemplateSetLine().Matches(template).Select(match => match.Groups[1].Value)];

        Assert.NotEmpty(named);
        Assert.All(named, name => Assert.True(
            inTemplate.Contains(name),
            $"{QuickStart} names the value {name}, which {InstallTemplate} does not set. The quick start installs with " +
            "the template alone, so a value it names has to be one the template has a line for."));
    }

    [Fact]
    public void Every_servability_defect_is_named_in_the_table_of_what_the_ACME_Server_serves()
    {
        WorkingTree.RequireGuideSources();

        string table = File.ReadAllText(Path.Combine(WorkingTree.Root, "docs/operations/certification-authority.md"));

        foreach (string defect in Enum.GetNames<Domain.Directory.ServabilityDefect>())
        {
            Assert.True(
                table.Contains($"`{defect}`", StringComparison.Ordinal),
                $"certification-authority.md does not name the servability defect '{defect}'. The table in " +
                "'What the ACME Server serves' is the one list of the reasons a template is not served.");
        }
    }

    [Fact]
    public void Every_file_a_document_names_exists()
    {
        List<string> missing = [];

        foreach (string document in Documents())
        {
            foreach (Match match in Backticked().Matches(File.ReadAllText(document)))
            {
                if (Unresolved(match.Groups[1].Value, Path.GetDirectoryName(document)!) is string fault)
                {
                    missing.Add($"{Relative(document)} {fault}");
                }
            }
        }

        Assert.Empty(missing);
    }

    [Fact]
    public void No_published_file_mentions_the_internal_technical_findings()
    {
        WorkingTree.RequireGuideSources();

        Assert.True(File.Exists(Path.Combine(WorkingTree.Root, TechnicalFindings)), $"{TechnicalFindings} is missing.");

        string[] published =
        [
            .. GuidePages(),
            Path.Combine(WorkingTree.Root, "README.md"),
            Path.Combine(WorkingTree.Root, "SECURITY.md"),
            Path.Combine(WorkingTree.Root, "CHANGELOG.md"),
            Path.Combine(WorkingTree.Root, "docs/contributing.md")
        ];

        List<string> citing = [.. published
            .Where(document => File.ReadAllText(document).Contains("technical-findings", StringComparison.OrdinalIgnoreCase))
            .Select(Relative)];

        Assert.True(citing.Count == 0,
            $"{string.Join(", ", citing)} mention technical-findings. {TechnicalFindings} is internal documentation " +
            "and the published files must not cite it: state the fact, with a short reason where an administrator needs one.");
    }

    /// <summary>
    /// The published text holds ASCII punctuation only, as the PKI-Blog does: typographic dashes, curly
    /// quotation marks, the ellipsis character, arrows and invisible characters mark a text as written or
    /// polished by a language model, and in code they break what an administrator copies. Code is not exempt.
    /// </summary>
    [Fact]
    public void The_User_Guide_and_the_files_published_with_it_hold_ASCII_punctuation_only()
    {
        WorkingTree.RequireGuideSources();

        List<string> found = [];
        int files = 0;

        foreach (string document in PunctuationScope())
        {
            List<string> inFile = DisallowedCharacters(Relative(document), File.ReadAllText(document, Encoding.UTF8));

            found.AddRange(inFile);
            files += inFile.Count > 0 ? 1 : 0;
        }

        Assert.True(
            found.Count == 0,
            $"{found.Count} characters in {files} files are not ASCII punctuation:\n{string.Join('\n', found)}\n" +
            "Write ' - ' for a dash between words and '-' in a range, '\"' and \"'\" for quotation marks, '...' for an " +
            "ellipsis, '>' in a menu path, '*', '/', '<=' and '~' in a formula, and a plain space for a special one; " +
            "rewrite bullets and emoji, and remove invisible characters. Letters with their accents and the section, " +
            "copyright, registered, trade mark, degree and euro signs are allowed.");
    }

    [Theory]
    [InlineData(0x2014)] // EM DASH
    [InlineData(0x2013)] // EN DASH
    [InlineData(0x201C)] // LEFT DOUBLE QUOTATION MARK
    [InlineData(0x2019)] // RIGHT SINGLE QUOTATION MARK
    [InlineData(0x2026)] // HORIZONTAL ELLIPSIS
    [InlineData(0x2192)] // RIGHTWARDS ARROW
    [InlineData(0x00A0)] // NO-BREAK SPACE
    [InlineData(0x200B)] // ZERO WIDTH SPACE
    [InlineData(0xFEFF)] // ZERO WIDTH NO-BREAK SPACE
    [InlineData(0x00B7)] // MIDDLE DOT
    [InlineData(0x1F600)] // an emoji, outside the Basic Multilingual Plane
    [InlineData(0x7F)] // DELETE, a control character
    public void A_typographic_or_invisible_character_is_not_ASCII_punctuation(int codePoint)
    {
        List<string> found = DisallowedCharacters("page.md", $"a{char.ConvertFromUtf32(codePoint)}b");

        Assert.Equal($"page.md:1:2: {CharacterLabel(new Rune(codePoint))}", Assert.Single(found));
    }

    [Theory]
    [InlineData('a')]
    [InlineData('z')]
    [InlineData('-')]
    [InlineData('"')]
    [InlineData('\'')]
    [InlineData('\t')]
    [InlineData(0x00FC)] // LATIN SMALL LETTER U WITH DIAERESIS
    [InlineData(0x0301)] // COMBINING ACUTE ACCENT
    [InlineData(0x00A7)] // SECTION SIGN
    [InlineData(0x00A9)] // COPYRIGHT SIGN
    [InlineData(0x00AE)] // REGISTERED SIGN
    [InlineData(0x2122)] // TRADE MARK SIGN
    [InlineData(0x00B0)] // DEGREE SIGN
    [InlineData(0x20AC)] // EURO SIGN
    [InlineData(0x1D400)] // MATHEMATICAL BOLD CAPITAL A, a letter outside the Basic Multilingual Plane
    public void ASCII_a_letter_of_any_script_and_the_six_symbols_are_allowed(int codePoint)
    {
        Assert.Empty(DisallowedCharacters("page.md", $"a{char.ConvertFromUtf32(codePoint)}b"));
    }

    [Fact]
    public void A_disallowed_character_is_reported_by_line_and_column_counted_in_characters()
    {
        string text = "first line\r\n\U0001F600 x — y\nlast…";

        List<string> found = DisallowedCharacters("docs/page.md", text);

        Assert.Equal(
            ["docs/page.md:2:1: U+1F600", "docs/page.md:2:5: U+2014 EM DASH", "docs/page.md:3:5: U+2026 HORIZONTAL ELLIPSIS"],
            found);
    }

    /// <summary>
    /// The files the ASCII punctuation rule covers: what the User Guide is built from (its pages, the
    /// changelog appendix and the guide's own texts) and the documents published with every release.
    /// </summary>
    private static IEnumerable<string> PunctuationScope() =>
        GuidePages().Concat(s_publishedBesideTheGuidePages.Select(file => Path.Combine(WorkingTree.Root, file)));

    /// <summary>Every character of a text that is not allowed, as <c>path:line:column: U+XXXX NAME</c>, both counted from 1.</summary>
    private static List<string> DisallowedCharacters(string path, string text)
    {
        List<string> found = [];
        string[] lines = text.Split('\n');

        for (int line = 0; line < lines.Length; line++)
        {
            int column = 0;

            // Runes rather than chars, so that a character outside the Basic Multilingual Plane is one
            // character, judged by its own category, and counted as one column.
            foreach (Rune rune in lines[line].EnumerateRunes())
            {
                column++;

                if (!IsAllowedCharacter(rune))
                {
                    found.Add($"{path}:{line + 1}:{column}: {CharacterLabel(rune)}");
                }
            }
        }

        return found;
    }

    /// <summary>
    /// Printable ASCII with tab, line feed and carriage return; a letter or a combining mark of any
    /// script, so that accented letters pass; or one of the six allowed symbols.
    /// </summary>
    private static bool IsAllowedCharacter(Rune rune)
    {
        if (rune.IsAscii)
        {
            return rune.Value is (>= 0x20 and < 0x7F) or '\t' or '\n' or '\r';
        }

        return s_allowedSymbols.Contains(rune.Value) || Rune.GetUnicodeCategory(rune) is
            UnicodeCategory.UppercaseLetter or UnicodeCategory.LowercaseLetter or UnicodeCategory.TitlecaseLetter
            or UnicodeCategory.ModifierLetter or UnicodeCategory.OtherLetter
            or UnicodeCategory.NonSpacingMark or UnicodeCategory.SpacingCombiningMark or UnicodeCategory.EnclosingMark;
    }

    private static string CharacterLabel(Rune rune) =>
        s_characterNames.TryGetValue(rune.Value, out string? name) ? $"U+{rune.Value:X4} {name}" : $"U+{rune.Value:X4}";

    /// <summary>One table of <see cref="GuideCharacters"/>: its <c>U+XXXX</c> keys as code points, with their names.</summary>
    private static Dictionary<int, string> CharacterTable(string table) =>
        JsonNode.Parse(File.ReadAllText(Path.Combine(WorkingTree.Root, GuideCharacters)))![table]!.AsObject()
            .ToDictionary(
                entry => int.Parse(entry.Key.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture),
                entry => entry.Value!.GetValue<string>());

    [Fact]
    public void Every_term_the_glossary_defines_is_a_term_of_the_domain_language()
    {
        WorkingTree.RequireGuideSources();

        HashSet<string> language = DomainLanguageTerms();
        string[] defined = GlossaryTerms();

        Assert.NotEmpty(defined);

        foreach (string term in defined)
        {
            Assert.True(
                language.Contains(term),
                $"{Glossary} defines '{term}', which CONTEXT.md does not. The User Guide's glossary is the " +
                "domain language written for administrators, so a term enters CONTEXT.md first.");
        }
    }

    [Fact]
    public void Every_term_of_the_domain_language_the_User_Guide_uses_is_in_its_glossary()
    {
        WorkingTree.RequireGuideSources();

        HashSet<string> defined = [.. GlossaryTerms()];
        string guide = string.Concat(
            GuidePages()
                .Where(page => !Relative(page).Equals(Glossary, StringComparison.Ordinal))
                .Select(File.ReadAllText));

        foreach (string term in DomainLanguageTerms())
        {
            if (guide.Contains(term, StringComparison.Ordinal))
            {
                Assert.True(defined.Contains(term), $"The User Guide uses '{term}', which {Glossary} does not define.");
            }
        }
    }

    [Fact]
    public void The_guide_and_the_changelog_write_Readiness_Report_Readiness_Endpoint_and_Wrap_Pressure_as_the_glossary_does()
    {
        WorkingTree.RequireGuideSources();

        string[] canonical = ["Readiness Report", "Readiness Endpoint", "Readiness Endpoints", "Wrap Pressure"];
        List<string> misspelled = [];

        foreach (string document in GuidePages().Append(Path.Combine(WorkingTree.Root, "CHANGELOG.md")))
        {
            // Code spans are quoted text (a wire message, a setting), not prose, so they are left out;
            // line breaks are folded so that a term wrapped across two lines is still one term.
            string prose = InlineCode().Replace(FencedCode().Replace(File.ReadAllText(document), " "), " ");
            prose = Whitespace().Replace(prose, " ");

            foreach (Match match in GlossaryTermSpelling().Matches(prose))
            {
                if (!canonical.Contains(match.Value, StringComparer.Ordinal))
                {
                    misspelled.Add($"{Relative(document)} writes '{match.Value}'");
                }
            }
        }

        Assert.True(
            misspelled.Count == 0,
            "These are glossary terms and are capitalised wherever they are meant: " + string.Join("; ", misspelled));
    }

    /// <summary>
    /// The three terms in any case. "Readiness reports" is left alone because it is the verb in "readiness
    /// reports the channel degraded"; only the plural of Readiness Endpoint is a plural of the term.
    /// </summary>
    [GeneratedRegex(@"\b(?:readiness report|readiness endpoints?|wrap pressure)\b", RegexOptions.IgnoreCase)]
    private static partial Regex GlossaryTermSpelling();

    /// <summary>A fenced code block, fences included.</summary>
    [GeneratedRegex(@"^[ \t]*(`{3,}|~{3,}).*?^[ \t]*\1[ \t]*\r?$", RegexOptions.Multiline | RegexOptions.Singleline)]
    private static partial Regex FencedCode();

    /// <summary>Text in backticks on one line.</summary>
    [GeneratedRegex(@"`[^`\r\n]*`")]
    private static partial Regex InlineCode();

    [GeneratedRegex(@"\s+")]
    private static partial Regex Whitespace();

    /// <summary>Every term <c>CONTEXT.md</c> defines: a bold line ending in a colon.</summary>
    private static HashSet<string> DomainLanguageTerms() =>
        [.. ContextTerm().Matches(File.ReadAllText(Path.Combine(WorkingTree.Root, "CONTEXT.md"))).Select(match => match.Groups[1].Value)];

    /// <summary>Every term the glossary defines: the term line of a definition list entry.</summary>
    private static string[] GlossaryTerms() =>
        [.. GlossaryTerm().Matches(File.ReadAllText(Path.Combine(WorkingTree.Root, Glossary))).Select(match => match.Groups[1].Value)];

    /// <summary>
    /// What is wrong with a backticked token as a reference to a file in this working tree, or null
    /// when it resolves or is not such a reference at all.
    /// </summary>
    private static string? Unresolved(string token, string directory)
    {
        if (!PathLike().IsMatch(token))
        {
            return null;
        }

        string reference = token.StartsWith("./", StringComparison.Ordinal) ? token[2..] : token;

        // The published snapshot holds docs/contributing.md and none of the rest of docs/ (ADR 0040),
        // nor the forge's workflows, nor what only runs in the private lab (ADR 0097), so a path into
        // them cannot be checked there; the full working tree checks it.
        if (!WorkingTree.HasGuideSources && s_unpublishedPrefixes.Any(prefix => reference.StartsWith(prefix, StringComparison.Ordinal)))
        {
            return null;
        }

        if (reference.EndsWith('/'))
        {
            return reference.Contains('/') && !Directory.Exists(Path.Combine(WorkingTree.Root, reference))
                ? $"names the directory '{token}'"
                : null;
        }

        if (!s_checkedExtensions.Contains(Path.GetExtension(reference), StringComparer.OrdinalIgnoreCase))
        {
            return null;
        }

        // A path is this working tree's own; a bare file name is a sibling document, which is this
        // documentation's own way of naming one, or something at the root.
        if (reference.Contains('/'))
        {
            return File.Exists(Path.Combine(WorkingTree.Root, reference)) ? null : $"names '{token}'";
        }

        if (!reference.EndsWith(".md", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        return File.Exists(Path.Combine(directory, reference)) || File.Exists(Path.Combine(WorkingTree.Root, reference))
            ? null
            : $"names the document '{token}', which is neither beside it nor at the working tree's root";
    }

    /// <summary>Every <c>Acme:</c> setting in the shipped defaults, flattened, as text.</summary>
    private static Dictionary<string, string> ShippedAcmeSettings()
    {
        JsonNode settings = JsonNode.Parse(File.ReadAllText(Path.Combine(WorkingTree.Root, ShippedSettings)))!;
        Dictionary<string, string> leaves = [];

        Flatten(settings["Acme"]!.AsObject(), "Acme", leaves);

        return leaves;
    }

    private static void Flatten(JsonObject node, string prefix, Dictionary<string, string> leaves)
    {
        foreach ((string name, JsonNode? child) in node)
        {
            string key = $"{prefix}:{name}";

            if (child is JsonObject nested)
            {
                Flatten(nested, key, leaves);

                continue;
            }

            string text = child!.ToJsonString();
            leaves[key] = text.StartsWith('"') ? JsonSerializer.Deserialize<string>(text)! : text;
        }
    }

    /// <summary>Every <c>Acme:</c> key the configuration reference documents, with its default cell.</summary>
    private static Dictionary<string, string> DocumentedSettings()
    {
        string document = File.ReadAllText(Path.Combine(WorkingTree.Root, ConfigurationReference));

        return SettingRow().Matches(document)
            .Where(match => match.Groups[1].Value.StartsWith("Acme:", StringComparison.Ordinal))
            .ToDictionary(match => match.Groups[1].Value, match => match.Groups[2].Value);
    }

    /// <summary>The pages the User Guide is built from.</summary>
    private static IEnumerable<string> GuidePages() =>
        Directory.EnumerateFiles(Path.Combine(WorkingTree.Root, "docs/operations"), "*.md")
            .Concat(Directory.EnumerateFiles(Path.Combine(WorkingTree.Root, ClientDirectory), "*.md"));

    /// <summary>The pages the manual publishes, in its order: the FILES list of <see cref="ManualScript"/>, as full paths.</summary>
    private static List<string> ManualPages()
    {
        Match files = ManualFiles().Match(File.ReadAllText(Path.Combine(WorkingTree.Root, ManualScript)));

        Assert.True(files.Success, $"{ManualScript} has no FILES list of the guide's pages.");

        return [.. files.Groups[1].Value.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(file => Path.Combine(WorkingTree.Root, file))];
    }

    /// <summary>Every document that is read by somebody: this working tree's own, not the scratchpad's.</summary>
    private static IEnumerable<string> Documents() =>
        Directory.EnumerateFiles(WorkingTree.Root, "*.md", SearchOption.TopDirectoryOnly)
            .Concat(Directory.EnumerateFiles(Path.Combine(WorkingTree.Root, "docs"), "*.md", SearchOption.AllDirectories))
            .Concat(Directory.EnumerateFiles(Path.Combine(WorkingTree.Root, "tests"), "README.md", SearchOption.AllDirectories));

    private static string Relative(string path) => Path.GetRelativePath(WorkingTree.Root, path).Replace('\\', '/');
}
