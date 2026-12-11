using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// The landing page and the profile page share one inline
/// stylesheet that the Content-Security-Policy allows by its hash, and nothing else: no script, no
/// style attribute, no resource from outside.
/// </summary>
public sealed partial class StyledHtmlPagesTests
{
    private const string SelectionUrl = "/";
    private const string Client = CertificateTemplateSpec.ClientAuthentication;

    [GeneratedRegex("<style>(.*?)</style>", RegexOptions.Singleline)]
    private static partial Regex StyleElement();

    [GeneratedRegex("<script|\\sstyle\\s*=|<img|<link|<iframe|<form|\\ssrc\\s*=", RegexOptions.IgnoreCase)]
    private static partial Regex Forbidden();

    [GeneratedRegex("https?://[^\\s\"<]*", RegexOptions.IgnoreCase)]
    private static partial Regex Address();

    private static async Task<AcmeServerHarness> HarnessAsync()
    {
        AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("WebA"),
            new CertificateTemplateSpec("WebB"),
            new CertificateTemplateSpec("MailRsa") { ExtendedKeyUsages = [Client] }.ForRsa(),
            new CertificateTemplateSpec("Evil</style><b>"),
            new CertificateTemplateSpec("Shown") { DisplayName = "</style><b>" },
            new CertificateTemplateSpec("Badge") { ExtendedKeyUsages = ["1.3.6.1.4.1.99999.1"] });
        harness.ActiveDirectory.AddApplicationPolicy("1.3.6.1.4.1.99999.1", "</style><b>Badge");
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        return harness;
    }

    private static async Task<(HttpResponseMessage Response, string Body)> GetAsync(AcmeServerHarness harness, string url)
    {
        using HttpClient http = harness.CreateClient();
        HttpResponseMessage response = await http.GetAsync(url, TestContext.Current.CancellationToken);

        return (response, await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    public static TheoryData<string> Pages => new() { "/", "/profiles/WebA", "/profiles/MailRsa" };

    [Theory]
    [MemberData(nameof(Pages))]
    public async Task The_policy_allows_exactly_the_stylesheet_that_is_in_the_page(string url)
    {
        using AcmeServerHarness harness = await HarnessAsync();

        (HttpResponseMessage response, string body) = await GetAsync(harness, url);

        string policy = Assert.Single(response.Headers.GetValues("Content-Security-Policy"));
        Match style = StyleElement().Match(body);
        string hash = "'sha256-" + Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(style.Groups[1].Value))) + "'";

        Assert.True(style.Success);
        Assert.Single(StyleElement().Matches(body));
        Assert.Equal($"default-src 'none'; style-src {hash}; frame-ancestors 'none'; base-uri 'none'; form-action 'none'", policy);
        Assert.DoesNotContain("unsafe-inline", policy, StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(Pages))]
    public async Task The_page_has_no_script_no_style_attribute_and_no_address_but_its_own_server(string url)
    {
        using AcmeServerHarness harness = await HarnessAsync();

        (_, string body) = await GetAsync(harness, url);
        string markup = StyleElement().Replace(body, string.Empty);

        Assert.DoesNotMatch(Forbidden(), markup);
        Assert.DoesNotMatch("(?i)url\\(|@import", StyleElement().Match(body).Groups[1].Value);
        Assert.All(
            Address().Matches(markup).Select(match => match.Value),
            address => Assert.StartsWith(AcmeServerHarness.BaseUrl + "/", address, StringComparison.Ordinal));
    }

    [Theory]
    [MemberData(nameof(Pages))]
    public async Task The_page_is_public_not_cached_and_marked_not_to_be_sniffed(string url)
    {
        using AcmeServerHarness harness = await HarnessAsync();

        (HttpResponseMessage response, _) = await GetAsync(harness, url);

        Assert.Equal(System.Net.HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("text/html", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal("utf-8", response.Content.Headers.ContentType?.CharSet);
        Assert.Equal("nosniff", Assert.Single(response.Headers.GetValues("X-Content-Type-Options")));
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
    }

    [Theory]
    [MemberData(nameof(Pages))]
    public async Task The_page_refuses_to_be_framed_also_by_a_browser_that_predates_frame_ancestors(string url)
    {
        using AcmeServerHarness harness = await HarnessAsync();

        (HttpResponseMessage response, _) = await GetAsync(harness, url);

        Assert.Equal("DENY", Assert.Single(response.Headers.GetValues("X-Frame-Options")));
    }

    [Fact]
    public async Task A_template_name_a_display_name_and_a_policy_name_that_close_the_style_element_stay_text()
    {
        using AcmeServerHarness harness = await HarnessAsync();
        (_, string landing) = await GetAsync(harness, "/");
        (_, string profile) = await GetAsync(harness, "/profiles/Shown");
        (_, string badge) = await GetAsync(harness, "/profiles/Badge");

        foreach (string body in new[] { landing, profile })
        {
            Assert.Contains("&lt;/style&gt;&lt;b&gt;", body);
        }

        foreach (string body in new[] { landing, profile, badge })
        {
            Assert.Single(StyleElement().Matches(body));
            Assert.DoesNotContain("</style><b>", body, StringComparison.Ordinal);
        }

        Assert.Contains("&lt;/style&gt;&lt;b&gt;Badge", landing);
        Assert.Contains("&lt;/style&gt;&lt;b&gt;Badge", badge);
    }

    [Fact]
    public async Task The_matrix_table_carries_a_class_for_its_number_of_columns_the_row_header_column_included()
    {
        using AcmeServerHarness harness = await HarnessAsync();

        (_, string body) = await GetAsync(harness, SelectionUrl);
        int columns = Regex.Count(body, "<th scope=\"col\">");

        Assert.True(columns >= 2, "the matrix has a row header column and at least one key column");
        Assert.Contains($"<table class=\"matrix cols-{Math.Min(columns, 8)}\">", body);
    }

    [Fact]
    public async Task A_matrix_wider_than_the_widest_column_class_carries_the_widest()
    {
        // Seven RSA minima make seven RSA key classes, and ECDSA P-256 an eighth: nine columns with
        // the row header column, one more than the stylesheet has a rule for.
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("WebEcdsa"),
            new CertificateTemplateSpec("Rsa2048").ForRsa(),
            new CertificateTemplateSpec("Rsa3072").ForRsa() with { MinimumKeySize = 3072 },
            new CertificateTemplateSpec("Rsa4096").ForRsa() with { MinimumKeySize = 4096 },
            new CertificateTemplateSpec("Rsa6144").ForRsa() with { MinimumKeySize = 6144 },
            new CertificateTemplateSpec("Rsa8192").ForRsa() with { MinimumKeySize = 8192 },
            new CertificateTemplateSpec("Rsa12288").ForRsa() with { MinimumKeySize = 12288 },
            new CertificateTemplateSpec("Rsa16384").ForRsa() with { MinimumKeySize = 16384 });
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        (_, string body) = await GetAsync(harness, SelectionUrl);

        Assert.Equal(9, Regex.Count(body, "<th scope=\"col\">"));
        Assert.Contains("<table class=\"matrix cols-8\">", body);
    }

    [Fact]
    public async Task The_served_stylesheet_has_a_rule_for_the_column_class_the_matrix_table_carries()
    {
        // Which class a number of columns gets, capped at the widest rule, is the test above; this
        // one checks only that the page's own stylesheet styles the class the table was given.
        using AcmeServerHarness harness = await HarnessAsync();

        (_, string body) = await GetAsync(harness, SelectionUrl);
        Match table = Regex.Match(body, @"<table class=""matrix cols-(\d+)"">");

        Assert.True(table.Success);
        Assert.Matches($@"\.matrix\.cols-{table.Groups[1].Value}\s*\{{", StyleElement().Match(body).Groups[1].Value);
    }

    [Fact]
    public async Task The_cells_carry_the_class_of_their_outcome_and_the_words_for_it()
    {
        using AcmeServerHarness harness = await HarnessAsync();

        (_, string body) = await GetAsync(harness, SelectionUrl);

        Assert.Contains("<td class=\"selected\"><a href=\"https://acme.example.test/profiles/MailRsa\">MailRsa</a></td>", body);
        Assert.Contains("<td class=\"ambiguous\">refused: ambiguous (<a href=\"", body);
        Assert.Contains("<td class=\"refused\">refused</td>", body);
        Assert.Contains("<span class=\"tag\">special purpose</span></th>", body);
        Assert.Contains("<div class=\"lead\">No usages, or</div>", body);
        Assert.Contains("<div class=\"usage\">Client Authentication<span class=\"oid\">1.3.6.1.5.5.7.3.2</span></div>", body);
        Assert.Contains("<p class=\"muted\">Every other request is refused", body);
        Assert.Contains("<div class=\"scroll\">", body);
        Assert.Contains("<meta name=\"viewport\"", body);
    }

    [Fact]
    public async Task A_fallback_cell_carries_a_tag_besides_its_class()
    {
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("Both") { ExtendedKeyUsages = [CertificateTemplateSpec.ServerAuthentication, Client] });
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        (_, string body) = await GetAsync(harness, SelectionUrl);

        Assert.Contains("<td class=\"selected\"><a href=\"https://acme.example.test/profiles/Both\">Both</a> <span class=\"tag\">fallback</span></td>", body);
    }

    [Fact]
    public async Task The_profile_page_lays_the_facts_out_as_a_list_and_highlights_where_it_is_chosen()
    {
        using AcmeServerHarness harness = await HarnessAsync();

        (_, string body) = await GetAsync(harness, "/profiles/MailRsa");

        Assert.Contains("<dl class=\"facts\">", body);
        Assert.Contains("<p class=\"chosen\">Chosen for clients that name no profile and ask for: Client Authentication <span class=\"oid\">(1.3.6.1.5.5.7.3.2)</span> with RSA keys of at least 2048 bits.</p>", body);
        Assert.Contains("<p class=\"muted\">The Certification Authority's own validity period setting can shorten this period.</p>", body);
        Assert.Contains("<meta name=\"viewport\"", body);
    }

    [Fact]
    public async Task The_page_has_dark_mode_narrow_screen_and_print_rules_and_nothing_the_policy_forbids()
    {
        using AcmeServerHarness harness = await HarnessAsync();

        (_, string body) = await GetAsync(harness, SelectionUrl);
        string style = StyleElement().Match(body).Groups[1].Value;

        Assert.Matches(@"@media\s*\(\s*prefers-color-scheme\s*:\s*dark\s*\)", style);
        Assert.Matches(@"@media\s*\(\s*max-width\s*:", style);
        Assert.Matches(@"@media\s+print\b", style);
        Assert.DoesNotContain("url(", style, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("@import", style, StringComparison.OrdinalIgnoreCase);
    }
}
