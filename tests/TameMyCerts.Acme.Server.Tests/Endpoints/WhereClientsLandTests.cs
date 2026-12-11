using System.Net;
using TameMyCerts.Acme.Server.Protocol;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// Where requests that name no profile land is shown in the Readiness Report (with the warnings
/// for administrators), in a section of the public landing page for client operators, and on the profile page of each
/// template that is chosen for something.
/// </summary>
public sealed class WhereClientsLandTests
{
    private const string CertificationAuthority = "CONTOSO-ISSUING-CA";
    private const string PageUrl = AcmeServerHarness.BaseUrl + "/";
    private const string RestrictedUrl = AcmeServerHarness.BaseUrl + "/health/template-selection";
    private const string Client = CertificateTemplateSpec.ClientAuthentication;

    private static AcmeServerHarness Harness(params CertificateTemplateSpec[] templates) =>
        new AcmeServerHarness().WithCertificationAuthority(CertificationAuthority, templates);

    private static async Task<AcmeResponse> PageAsync(AcmeServerHarness harness)
    {
        using AcmeTestClient client = new(harness);

        return await client.GetAsync(PageUrl, TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task The_report_lists_every_row_and_key_class_with_the_ties_named_and_warns_about_them()
    {
        using AcmeServerHarness harness = Harness(
            new CertificateTemplateSpec("WebA"),
            new CertificateTemplateSpec("WebB"),
            new CertificateTemplateSpec("Mail") { ExtendedKeyUsages = [Client] });
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Contains(
            """"templateSelection":[{"extendedKeyUsages":[],"key":"ECDSA P-256","outcome":"ambiguous","certificateTemplates":["WebA","WebB"],"fallback":false},"""",
            ready.Body);
        Assert.Contains(
            """"{"extendedKeyUsages":["1.3.6.1.5.5.7.3.2"],"key":"ECDSA P-256","outcome":"selected","certificateTemplates":["Mail"],"fallback":false}]"""",
            ready.Body);
        Assert.Contains("\"warnings\":[{\"warning\":\"TemplateSelectionAmbiguous\",\"detail\":\"A client that names no profile and asks for no usages or Server Authentication with ECDSA P-256 keys is refused: 'WebA' and 'WebB' tie.", ready.Body);
        Assert.Contains("\"status\":\"healthy\",\"checkedAt\"", ready.Body);
    }

    [Fact]
    public async Task A_grid_cell_no_template_takes_is_listed_as_noMatch()
    {
        using AcmeServerHarness harness = Harness(
            new CertificateTemplateSpec("Web"),
            new CertificateTemplateSpec("MailRsa") { ExtendedKeyUsages = [Client] }.ForRsa());
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Contains(
            """"{"extendedKeyUsages":[],"key":"RSA of at least 2048 bits","outcome":"noMatch","certificateTemplates":[],"fallback":false}"""",
            ready.Body);
    }

    [Fact]
    public async Task Without_a_default_selection_the_report_says_every_client_that_names_no_profile_is_refused()
    {
        using AcmeServerHarness harness = Harness(new CertificateTemplateSpec("Mail") { ExtendedKeyUsages = [Client] });
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Contains("\"warning\":\"NoDefaultSelection\"", ready.Body);
        Assert.Contains("every client that names no profile is refused", ready.Body);
        Assert.Contains("\"status\":\"healthy\",\"checkedAt\"", ready.Body);
    }

    [Fact]
    public async Task A_Superseded_Template_still_chosen_for_a_key_no_successor_accepts_is_a_warning_only_in_the_report()
    {
        using AcmeServerHarness harness = Harness(
            new CertificateTemplateSpec("WebRsa").ForRsa(),
            new CertificateTemplateSpec("WebP256") { SupersededTemplates = ["WebRsa"] });
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);
        AcmeResponse page = await PageAsync(harness);

        Assert.Contains(
            "\"warnings\":[{\"warning\":\"SupersededTemplateStillSelected\",\"detail\":\"Superseded Template 'WebRsa' is still chosen " +
            "for a client that names no profile and sends RSA keys of at least 2048 bits",
            ready.Body);
        Assert.Contains("\"status\":\"healthy\",\"checkedAt\"", ready.Body);
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        Assert.Contains("<th scope=\"col\">ECDSA P-256</th>", page.Body);
        Assert.DoesNotContain("SupersededTemplateStillSelected", page.Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_Superseded_Template_still_chosen_for_usages_no_successor_offers_says_so_in_the_report()
    {
        using AcmeServerHarness harness = Harness(
            new CertificateTemplateSpec("Web"),
            new CertificateTemplateSpec("WebVpn") { SupersededTemplates = ["Web"], ExtendedKeyUsages = ["1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.8.2.2"] });
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Contains(
            "\"warning\":\"SupersededTemplateStillSelected\",\"detail\":\"Superseded Template 'Web' is still chosen for a client that " +
            "names no profile and sends ECDSA P-256 keys (rows: no usages or Server Authentication; Server Authentication + Client " +
            "Authentication), because its successor 'WebVpn' does not offer the extended key usages those rows are served by.",
            ready.Body);
    }

    [Fact]
    public async Task A_Superseded_Template_kept_because_a_third_template_would_take_its_clients_says_so_in_the_report()
    {
        // #1062: without AcmeWebServer, its successor and AcmeClientServer would tie, so it stays.
        using AcmeServerHarness harness = Harness(
            new CertificateTemplateSpec("AcmeWebServer"),
            new CertificateTemplateSpec("AcmeClientServer") { ExtendedKeyUsages = [CertificateTemplateSpec.ServerAuthentication, Client] },
            new CertificateTemplateSpec("AcmeWebServer2")
            {
                SupersededTemplates = ["AcmeWebServer"],
                ExtendedKeyUsages = [CertificateTemplateSpec.ServerAuthentication, Client],
            });
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);
        AcmeResponse page = await PageAsync(harness);

        Assert.Contains(
            "{\"warning\":\"SupersededTemplateStillSelected\",\"detail\":\"Superseded Template 'AcmeWebServer' is still chosen for " +
            "a client that names no profile and sends ECDSA P-256 keys (rows: no usages or Server Authentication), because its " +
            "successor 'AcmeWebServer2' would not be chosen for them without it: 'AcmeClientServer' and 'AcmeWebServer2' would tie",
            ready.Body);
        Assert.Contains("\"status\":\"healthy\",\"checkedAt\"", ready.Body);
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        Assert.Contains("<th scope=\"col\">ECDSA P-256</th>", page.Body);
        Assert.DoesNotContain("SupersededTemplateStillSelected", page.Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_report_leaves_the_table_and_the_warnings_out_when_nothing_is_Servable()
    {
        using AcmeServerHarness harness = Harness(new CertificateTemplateSpec("Web") { EnrollPermitted = false });
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, ready.StatusCode);
        Assert.Contains("\"certificateTemplate\":\"Web\"", ready.Body);
        Assert.Contains("\"servable\":false,\"defect\":\"EnrollPermissionMissing\"", ready.Body);
        Assert.DoesNotContain("templateSelection", ready.Body, StringComparison.Ordinal);
        Assert.DoesNotContain("NoDefaultSelection", ready.Body, StringComparison.Ordinal);
    }


    [Fact]
    public async Task The_page_shows_the_matrix_and_what_is_always_refused_to_an_anonymous_caller_but_no_warning()
    {
        using AcmeServerHarness harness = Harness(new CertificateTemplateSpec("WebA"), new CertificateTemplateSpec("WebB"));
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AcmeResponse page = await PageAsync(harness);

        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        Assert.Equal("text/html", page.ContentType);
        Assert.Contains("<th scope=\"col\">ECDSA P-256</th>", page.Body);
        Assert.Contains(
            "<td class=\"ambiguous\">refused: ambiguous (" +
            "<a href=\"https://acme.example.test/profiles/WebA\">WebA</a>, <a href=\"https://acme.example.test/profiles/WebB\">WebB</a>)</td>",
            page.Body);
        Assert.Contains("Every other request is refused", page.Body);
        Assert.Contains("Ask your PKI administrators to resolve it.", page.Body);
        Assert.DoesNotContain("TemplateSelectionAmbiguous", page.Body, StringComparison.Ordinal);
        Assert.DoesNotContain("NoDefaultSelection", page.Body, StringComparison.Ordinal);
        Assert.DoesNotContain("callout", page.Body, StringComparison.Ordinal);
        Assert.DoesNotContain("<h2>Warnings</h2>", page.Body, StringComparison.Ordinal);
        Assert.DoesNotContain("change", page.Body, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task The_restricted_page_is_gone_for_a_caller_on_this_host_as_for_anyone()
    {
        using AcmeServerHarness harness = Harness(new CertificateTemplateSpec("Web"));
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        using AcmeTestClient client = new(harness);

        AcmeResponse remote = await client.GetAsync(RestrictedUrl, TestContext.Current.CancellationToken);
        harness.RemoteIpAddress = IPAddress.Loopback;
        AcmeResponse local = await client.GetAsync(RestrictedUrl, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, remote.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, local.StatusCode);
        Assert.Equal("application/problem+json", local.ContentType);
    }

    [Fact]
    public async Task The_page_names_a_template_without_quotes_and_marks_a_fallback_besides_the_policy_headers()
    {
        using AcmeServerHarness harness = Harness(new CertificateTemplateSpec("Both") { ExtendedKeyUsages = [CertificateTemplateSpec.ServerAuthentication, Client] });
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        using HttpClient http = harness.CreateClient();

        HttpResponseMessage response = await http.GetAsync(PageUrl, TestContext.Current.CancellationToken);
        string body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);

        Assert.Contains(">Both</a> <span class=\"tag\">fallback</span></td>", body);
        Assert.DoesNotContain("&#39;", body, StringComparison.Ordinal);
        Assert.Equal(HtmlPageStyle.ContentSecurityPolicy, Assert.Single(response.Headers.GetValues("Content-Security-Policy")));
        Assert.Equal("nosniff", Assert.Single(response.Headers.GetValues("X-Content-Type-Options")));
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
    }

    [Fact]
    public async Task Every_string_a_template_contributes_is_encoded_on_the_page()
    {
        using AcmeServerHarness harness = Harness(new CertificateTemplateSpec("Web<b>&Co"));
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AcmeResponse page = await PageAsync(harness);

        Assert.Contains(">Web&lt;b&gt;&amp;Co</a>", page.Body);
        Assert.Contains("/profiles/Web%3Cb%3E%26Co\"", page.Body);
        Assert.DoesNotContain("<b>", page.Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_page_says_so_when_nothing_is_Servable()
    {
        using AcmeServerHarness harness = Harness(new CertificateTemplateSpec("Web") { EnrollPermitted = false });
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AcmeResponse page = await PageAsync(harness);

        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        Assert.Contains("No profile is offered, so every request is refused.", page.Body);
        Assert.DoesNotContain("<table", page.Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_profile_page_lists_every_request_its_template_is_chosen_for_and_omits_the_line_when_it_wins_nothing()
    {
        using AcmeServerHarness harness = Harness(
            new CertificateTemplateSpec("Mail") { ExtendedKeyUsages = [Client] },
            new CertificateTemplateSpec("Old"),
            new CertificateTemplateSpec("New") { SupersededTemplates = ["Old"] });
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        using HttpClient http = harness.CreateClient();

        string mail = await http.GetStringAsync("/profiles/Mail", TestContext.Current.CancellationToken);
        string old = await http.GetStringAsync("/profiles/Old", TestContext.Current.CancellationToken);
        string current = await http.GetStringAsync("/profiles/New", TestContext.Current.CancellationToken);

        Assert.Contains("<p class=\"chosen\">Chosen for clients that name no profile and ask for: Client Authentication <span class=\"oid\">(1.3.6.1.5.5.7.3.2)</span> with ECDSA P-256 keys.</p>", mail);
        Assert.DoesNotContain("Chosen for", old, StringComparison.Ordinal);
        Assert.Contains(
            "ask for: no usages, or Server Authentication <span class=\"oid\">(1.3.6.1.5.5.7.3.1)</span> with ECDSA P-256 keys; " +
            "Server Authentication <span class=\"oid\">(1.3.6.1.5.5.7.3.1)</span> + Client Authentication <span class=\"oid\">(1.3.6.1.5.5.7.3.2)</span> with ECDSA P-256 keys.",
            current);
    }
}
