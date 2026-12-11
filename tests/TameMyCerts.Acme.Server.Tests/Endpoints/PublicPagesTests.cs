using System.Diagnostics;
using System.Net;
using System.Text.RegularExpressions;
using TameMyCerts.Acme.Server.Endpoints;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// The landing page at the root, with the profile selection table in its own section, and the profile
/// pages: all public, linked to each other, and none of them changes an answer an ACME client or a
/// monitor gets.
/// </summary>
public sealed partial class PublicPagesTests
{
    private const string CertificationAuthority = "CONTOSO-ISSUING-CA";
    private const string Base = AcmeServerHarness.BaseUrl;

    [GeneratedRegex("href=\"([^\"]*)\"")]
    private static partial Regex Href();

    private static AcmeServerHarness Harness(params CertificateTemplateSpec[] templates) =>
        new AcmeServerHarness().WithCertificationAuthority(CertificationAuthority, templates);

    private static async Task<(HttpResponseMessage Response, string Body)> GetAsync(AcmeServerHarness harness, string path)
    {
        using HttpClient client = harness.CreateClient();
        HttpResponseMessage response = await client.GetAsync(path, TestContext.Current.CancellationToken);

        return (response, await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    private static AcmeServerHarness TwoProfiles() => Harness(
        new CertificateTemplateSpec("AcmeWebServer") { DisplayName = "ACME Web Server" },
        new CertificateTemplateSpec("AcmeMail") { ExtendedKeyUsages = [CertificateTemplateSpec.ClientAuthentication] });

    [Fact]
    public async Task The_landing_page_answers_200_to_an_anonymous_caller_and_the_separate_overview_page_is_gone()
    {
        using AcmeServerHarness harness = TwoProfiles();

        (HttpResponseMessage landing, _) = await GetAsync(harness, "/");
        (HttpResponseMessage overview, _) = await GetAsync(harness, "/template-selection");

        Assert.Equal(HttpStatusCode.OK, landing.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, overview.StatusCode);
    }

    [Fact]
    public async Task The_restricted_overview_is_gone()
    {
        using AcmeServerHarness harness = TwoProfiles();
        harness.RemoteIpAddress = IPAddress.Loopback;

        (HttpResponseMessage response, _) = await GetAsync(harness, "/health/template-selection");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task The_landing_page_changes_no_other_answer()
    {
        using AcmeServerHarness harness = TwoProfiles();
        using HttpClient client = harness.CreateClient();

        HttpResponseMessage directory = await client.GetAsync("/acme/directory", TestContext.Current.CancellationToken);
        HttpResponseMessage live = await client.GetAsync("/health/live", TestContext.Current.CancellationToken);
        HttpResponseMessage profile = await client.GetAsync("/profiles/AcmeWebServer", TestContext.Current.CancellationToken);
        HttpResponseMessage unknownProfile = await client.GetAsync("/profiles/Nothing", TestContext.Current.CancellationToken);
        HttpResponseMessage health = await client.GetAsync("/health", TestContext.Current.CancellationToken);
        HttpResponseMessage nested = await client.GetAsync("/template-selection/extra", TestContext.Current.CancellationToken);
        HttpResponseMessage index = await client.GetAsync("/index.html", TestContext.Current.CancellationToken);
        HttpResponseMessage post = await client.PostAsync("/", new StringContent(string.Empty), TestContext.Current.CancellationToken);
        HttpResponseMessage head = await client.SendAsync(new HttpRequestMessage(HttpMethod.Head, "/"), TestContext.Current.CancellationToken);

        Assert.Equal("application/json", directory.Content.Headers.ContentType?.MediaType);
        Assert.Contains("\"newNonce\"", await directory.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        Assert.Equal(HttpStatusCode.OK, live.StatusCode);
        Assert.Equal(HttpStatusCode.OK, profile.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, unknownProfile.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, health.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, nested.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, index.StatusCode);
        // The root is a resource read with GET: HEAD is answered, any other method refused.
        Assert.Equal(HttpStatusCode.MethodNotAllowed, post.StatusCode);
        Assert.Equal(HttpStatusCode.OK, head.StatusCode);
        Assert.Equal("application/problem+json", post.Content.Headers.ContentType?.MediaType);
    }

    [Fact]
    public async Task The_landing_page_shows_the_directory_URL_to_copy()
    {
        using AcmeServerHarness harness = TwoProfiles();

        (_, string body) = await GetAsync(harness, "/");

        Assert.Contains($"<code class=\"url\">{Base}/acme/directory</code>", body);
        Assert.Contains("an ACME Server (RFC 8555)", body);
        Assert.Contains("Active Directory Certificate Services", body);
    }

    [Fact]
    public async Task The_landing_page_is_captioned_The_TameMyCerts_ACME_server_in_its_title_and_heading()
    {
        using AcmeServerHarness harness = TwoProfiles();

        (_, string body) = await GetAsync(harness, "/");

        Assert.Contains("<title>The TameMyCerts ACME Server</title>", body);
        Assert.Contains("<h1>The TameMyCerts ACME Server</h1>", body);
        Assert.DoesNotContain("This is an ACME", body, StringComparison.Ordinal);
        Assert.DoesNotContain("ACME server", body, StringComparison.Ordinal);
    }

    private static string ChallengeSection(string landing)
    {
        const string heading = "<h2>Challenge types</h2>";
        int start = landing.IndexOf(heading, StringComparison.Ordinal);
        Assert.True(start >= 0, "the page has a Challenge types section");
        int end = landing.IndexOf("<h2>", start + heading.Length, StringComparison.Ordinal);

        return landing[start..(end < 0 ? landing.Length : end)];
    }

    private static string[] TypesIn(string section) =>
        [.. Regex.Matches(section, "<dt><code>([^<]*)</code></dt>").Select(match => match.Groups[1].Value)];

    [Fact]
    public async Task The_landing_page_lists_the_types_offered_by_default_in_a_stable_order_with_the_words_of_the_User_Guide()
    {
        using AcmeServerHarness harness = TwoProfiles();

        (_, string body) = await GetAsync(harness, "/");
        string section = ChallengeSection(body);

        Assert.Equal(["dns-01", "http-01", "tls-alpn-01"], TypesIn(section));
        Assert.Contains("TXT record at <code>_acme-challenge.&lt;name&gt;</code>", section);
        Assert.Contains("the Key Authorization over HTTP on port 80 of the Identifier's host", section);
        Assert.Contains("on port 443 of the Identifier's host", section);
        Assert.DoesNotContain("dns-persist-01", section, StringComparison.Ordinal);
        Assert.DoesNotContain("_validation-persist", section, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_landing_page_lists_only_the_types_that_are_offered_not_those_merely_implemented()
    {
        using AcmeServerHarness harness = TwoProfiles().WithList("Acme:Validation:OfferedChallengeTypes", "tls-alpn-01");

        (_, string body) = await GetAsync(harness, "/");

        Assert.Equal(["tls-alpn-01"], TypesIn(ChallengeSection(body)));
        Assert.DoesNotContain("_acme-challenge", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_landing_page_names_the_issuer_domain_name_to_write_when_dns_persist_01_is_offered()
    {
        using AcmeServerHarness harness = TwoProfiles().WithList("Acme:Validation:OfferedChallengeTypes", "http-01", "dns-persist-01");

        (_, string body) = await GetAsync(harness, "/");
        string section = ChallengeSection(body);

        Assert.Equal(["dns-persist-01", "http-01"], TypesIn(section));
        Assert.Contains("<code>_validation-persist.&lt;name&gt;</code>", section);
        Assert.Contains("<code>acme.example.test</code>", section);
    }

    [Fact]
    public async Task The_landing_page_names_every_configured_issuer_domain_name()
    {
        using AcmeServerHarness harness = TwoProfiles()
            .WithList("Acme:Validation:OfferedChallengeTypes", "dns-persist-01")
            .WithList("Acme:Validation:DnsPersistIssuerDomainNames", "pki.contoso.test", "acme.fabrikam.test");

        (_, string body) = await GetAsync(harness, "/");

        Assert.Contains("<code>pki.contoso.test</code>, <code>acme.fabrikam.test</code>", ChallengeSection(body));
    }

    [Fact]
    public async Task A_changed_offer_shows_on_the_next_request_of_the_landing_page()
    {
        using AcmeServerHarness harness = TwoProfiles();

        (_, string before) = await GetAsync(harness, "/");
        harness.ReloadList("Acme:Validation:OfferedChallengeTypes", "dns-01", "dns-persist-01");
        (_, string after) = await GetAsync(harness, "/");
        harness.ReloadList("Acme:Validation:DnsPersistIssuerDomainNames", "pki.contoso.test");
        (_, string renamed) = await GetAsync(harness, "/");

        Assert.Equal(["dns-01", "http-01", "tls-alpn-01"], TypesIn(ChallengeSection(before)));
        Assert.Equal(["dns-01", "dns-persist-01"], TypesIn(ChallengeSection(after)));
        Assert.Contains("<code>acme.example.test</code>", ChallengeSection(after));
        Assert.Contains("<code>pki.contoso.test</code>", ChallengeSection(renamed));
        Assert.DoesNotContain("acme.example.test", ChallengeSection(renamed), StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_landing_page_lists_exactly_the_Servable_profiles_with_their_descriptions_and_links()
    {
        using AcmeServerHarness harness = Harness(
            new CertificateTemplateSpec("AcmeWebServer") { DisplayName = "ACME Web Server" },
            new CertificateTemplateSpec("AcmeMail") { ExtendedKeyUsages = [CertificateTemplateSpec.ClientAuthentication] },
            new CertificateTemplateSpec("Blocked") { EnrollPermitted = false },
            new CertificateTemplateSpec("Online") { IsOfflineTemplate = false });

        (_, string body) = await GetAsync(harness, "/");

        Assert.Contains($"<dt><a href=\"{Base}/profiles/AcmeMail\">AcmeMail</a></dt><dd>AcmeMail (ECDSA P-256)</dd>", body);
        Assert.Contains($"<dt><a href=\"{Base}/profiles/AcmeWebServer\">AcmeWebServer</a></dt><dd>ACME Web Server (ECDSA P-256)</dd>", body);
        Assert.DoesNotContain("Blocked", body, StringComparison.Ordinal);
        Assert.DoesNotContain("Online", body, StringComparison.Ordinal);
        Assert.True(body.IndexOf("AcmeMail</a>", StringComparison.Ordinal) < body.IndexOf("AcmeWebServer</a>", StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_landing_page_says_so_when_no_profile_is_offered_and_still_answers()
    {
        using AcmeServerHarness harness = Harness(new CertificateTemplateSpec("Blocked") { EnrollPermitted = false });

        (HttpResponseMessage response, string body) = await GetAsync(harness, "/");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("No profile is offered at the moment", body);
        Assert.DoesNotContain("Do not set a profile", body, StringComparison.Ordinal);
        Assert.Contains("No profile is offered, so every request is refused.", body);
        Assert.DoesNotContain("/profiles/", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_landing_page_carries_the_selection_table_in_a_linkable_section_and_points_to_the_client_guides()
    {
        using AcmeServerHarness harness = TwoProfiles();

        (_, string landing) = await GetAsync(harness, "/");

        Assert.Contains("<section id=\"profile-selection\">", landing);
        Assert.DoesNotContain($"{Base}/template-selection", landing, StringComparison.Ordinal);
        Assert.Contains("<h2>Profile selection</h2>", landing);
        Assert.Contains("<th scope=\"col\">ECDSA P-256</th>", landing);
        Assert.Contains($"<td class=\"selected\"><a href=\"{Base}/profiles/AcmeWebServer\">AcmeWebServer</a></td>", landing);
        Assert.Contains("Every other request is refused", landing);
        Assert.Contains("\"Onboarding an ACME client\"", landing);
    }

    [Fact]
    public async Task The_landing_page_and_every_profile_page_carry_the_same_advisory_and_no_template_wording()
    {
        using AcmeServerHarness harness = TwoProfiles();
        string advisory = $"<p class=\"advisory\"><strong>Do not set a profile in your ACME client</strong> unless your PKI administrators tell you to. A client that names none is given its profile by the ACME Server (see <a href=\"{Base}/#profile-selection\">Profile selection</a>), and is moved to the successor when the PKI administrators replace a profile. A client that names a profile stays on it, and its renewals fail once that profile is withdrawn.</p>";

        (_, string landing) = await GetAsync(harness, "/");
        (_, string profile) = await GetAsync(harness, "/profiles/AcmeWebServer");

        Assert.Contains(advisory, landing, StringComparison.Ordinal);
        Assert.Contains(advisory, profile, StringComparison.Ordinal);
        Assert.DoesNotContain("A client names the profile it wants", landing, StringComparison.Ordinal);
        Assert.DoesNotContain("surest way", landing, StringComparison.Ordinal);
        Assert.DoesNotContain("template-selection", landing, StringComparison.Ordinal);
        Assert.DoesNotContain("emplate", landing[landing.IndexOf("<body>", StringComparison.Ordinal)..], StringComparison.Ordinal);
        Assert.DoesNotContain("emplate", profile[profile.IndexOf("<body>", StringComparison.Ordinal)..], StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_landing_page_tells_the_reader_directly_below_the_Directory_URL_that_renewal_is_the_clients_job()
    {
        using AcmeServerHarness harness = TwoProfiles();
        const string notice = "<p class=\"renewal\"><strong>Renewal is your client's job.</strong> This server sends no expiry warnings. Use an ACME client that supports renewal information (ARI, RFC 9773), so that it renews when the server tells it to.</p>";

        (_, string landing) = await GetAsync(harness, "/");
        (_, string profile) = await GetAsync(harness, "/profiles/AcmeWebServer");

        int directory = landing.IndexOf("<h2>Directory URL</h2>", StringComparison.Ordinal);
        int noticeAt = landing.IndexOf(notice, StringComparison.Ordinal);
        Assert.True(directory >= 0 && noticeAt > directory);
        Assert.True(noticeAt < landing.IndexOf("<h2>Profiles</h2>", StringComparison.Ordinal));
        Assert.DoesNotContain(notice, profile, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_landing_page_shows_the_Terms_of_Service_only_when_they_are_configured()
    {
        using AcmeServerHarness without = TwoProfiles();
        using AcmeServerHarness with = TwoProfiles().WithSetting("Acme:TermsOfServiceUrl", "https://pki.example.test/terms?a=1&b=<2>");

        (_, string absent) = await GetAsync(without, "/");
        (_, string present) = await GetAsync(with, "/");

        Assert.DoesNotContain("Terms of service", absent, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("<h2>Terms of service</h2>", present);
        Assert.Contains("<a href=\"https://pki.example.test/terms?a=1&amp;b=&lt;2&gt;\">https://pki.example.test/terms?a=1&amp;b=&lt;2&gt;</a>", present);
    }

    [Fact]
    public async Task The_landing_page_describes_the_data_handling_from_the_settings_in_force()
    {
        using AcmeServerHarness recording = TwoProfiles()
            .WithSetting("Acme:Issuance:RecordClientInRequest", "true")
            .WithSetting("Acme:Retention:AccountDormancy", "400.00:00:00");
        using AcmeServerHarness leavingOut = TwoProfiles()
            .WithSetting("Acme:Issuance:RecordClientInRequest", "false");

        (_, string recorded) = await GetAsync(recording, "/");
        (_, string notRecorded) = await GetAsync(leavingOut, "/");

        Assert.Contains("<h2>Data protection</h2>", recorded);
        Assert.Contains("<dt>Accounts</dt><dd>Deleted after 400 days in which the key of the Account signed nothing, and only if it holds no certificate that is still kept and no Order.</dd>", recorded);
        Assert.Contains("<dt>Contact addresses</dt><dd>Not stored. A client may send them; they are discarded.</dd>", recorded);
        Assert.Contains("This server sends no e-mail", recorded);
        Assert.Contains("until the certificate expires plus 30 days", recorded);
        Assert.Contains("are recorded in the certificate request at the Certification Authority", recorded);
        Assert.Contains("are not sent to the Certification Authority", notRecorded);
        Assert.Contains("Deleted after 730 days in which", notRecorded);
        Assert.DoesNotContain("privacy policy", recorded, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task The_landing_page_links_the_privacy_policy_only_when_one_is_configured()
    {
        using AcmeServerHarness with = TwoProfiles().WithSetting("Acme:PrivacyPolicyUrl", "https://pki.example.test/privacy?a=1&b=<2>");

        (_, string present) = await GetAsync(with, "/");

        Assert.Contains("<a href=\"https://pki.example.test/privacy?a=1&amp;b=&lt;2&gt;\">https://pki.example.test/privacy?a=1&amp;b=&lt;2&gt;</a>", present);
    }

    [Fact]
    public async Task The_landing_page_names_no_product_version_and_links_no_readiness_report()
    {
        using AcmeServerHarness harness = TwoProfiles();

        (_, string body) = await GetAsync(harness, "/");
        string? informational = typeof(AcmeEndpoints).Assembly.GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute), false)
            .Cast<System.Reflection.AssemblyInformationalVersionAttribute>()
            .Select(attribute => attribute.InformationalVersion)
            .FirstOrDefault();

        Assert.DoesNotContain("version", body, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(typeof(AcmeEndpoints).Assembly.GetName().Version!.ToString(), body, StringComparison.Ordinal);
        Assert.DoesNotContain(FileVersionInfo.GetVersionInfo(typeof(AcmeEndpoints).Assembly.Location).FileVersion!, body, StringComparison.Ordinal);

        if (informational is not null)
        {
            Assert.DoesNotContain(informational, body, StringComparison.Ordinal);
        }

        Assert.DoesNotContain("/health", body, StringComparison.Ordinal);
        Assert.DoesNotContain("readiness", body, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Every_cell_links_to_the_profile_page_it_names_and_the_link_resolves()
    {
        using AcmeServerHarness harness = Harness(
            new CertificateTemplateSpec("WebA"),
            new CertificateTemplateSpec("WebB"),
            new CertificateTemplateSpec("Mail") { ExtendedKeyUsages = [CertificateTemplateSpec.ClientAuthentication] });

        (_, string body) = await GetAsync(harness, "/");

        Assert.Contains($"<td class=\"selected\"><a href=\"{Base}/profiles/Mail\">Mail</a></td>", body);
        Assert.Contains($"(<a href=\"{Base}/profiles/WebA\">WebA</a>, <a href=\"{Base}/profiles/WebB\">WebB</a>)", body);

        foreach (string profile in new[] { "WebA", "WebB", "Mail" })
        {
            (HttpResponseMessage response, _) = await GetAsync(harness, $"/profiles/{profile}");

            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }
    }

    [Fact]
    public async Task Every_profile_page_links_to_the_selection_table_and_to_the_landing_page_even_when_it_wins_nothing()
    {
        using AcmeServerHarness harness = Harness(
            new CertificateTemplateSpec("Old"),
            new CertificateTemplateSpec("New") { SupersededTemplates = ["Old"] });

        foreach (string profile in new[] { "Old", "New" })
        {
            (_, string body) = await GetAsync(harness, $"/profiles/{profile}");
            string[] links = [.. Href().Matches(body).Select(match => match.Groups[1].Value)];

            Assert.Contains($"{Base}/#profile-selection", links);
            Assert.Contains($"{Base}/", links);
            Assert.DoesNotContain(links, link => link.Contains("/template-selection", StringComparison.Ordinal) && !link.EndsWith("/#profile-selection", StringComparison.Ordinal));
        }

        (_, string chosen) = await GetAsync(harness, "/profiles/New");

        Assert.True(
            chosen.IndexOf("class=\"chosen\"", StringComparison.Ordinal) < chosen.LastIndexOf($"{Base}/#profile-selection", StringComparison.Ordinal),
            "the link to the selection table is next to the \"Chosen for\" line");
    }

    [Fact]
    public async Task Links_follow_the_configured_base_path()
    {
        using AcmeServerHarness harness = TwoProfiles().WithSetting("Acme:BaseUrl", "https://acme.example.test/pki");

        (_, string body) = await GetAsync(harness, "/");

        Assert.Contains("<code class=\"url\">https://acme.example.test/pki/acme/directory</code>", body);
        Assert.Contains("<a href=\"https://acme.example.test/pki/profiles/AcmeWebServer\">", body);
        Assert.Contains("<a href=\"https://acme.example.test/pki/profiles/AcmeMail\">", body);
    }

    [Fact]
    public async Task A_usage_goes_by_its_built_in_name_its_Application_Policy_name_or_its_OID_alone()
    {
        using AcmeServerHarness harness = Harness(
            new CertificateTemplateSpec("Web"),
            new CertificateTemplateSpec("Badge") { ExtendedKeyUsages = ["1.3.6.1.4.1.99999.1", "1.3.6.1.4.1.99999.2"] });
        harness.ActiveDirectory.AddApplicationPolicy("1.3.6.1.4.1.99999.1", "Contoso Badge Reader");

        (_, string profile) = await GetAsync(harness, "/profiles/Badge");
        (_, string overview) = await GetAsync(harness, "/");

        Assert.Contains(
            "<dd>Contoso Badge Reader <span class=\"oid\">(1.3.6.1.4.1.99999.1)</span>, <span class=\"oid\">1.3.6.1.4.1.99999.2</span></dd>",
            profile);
        Assert.Contains(
            "<div class=\"usage\">Contoso Badge Reader<span class=\"oid\">1.3.6.1.4.1.99999.1</span></div>" +
            "<div class=\"usage\"><span class=\"plus\">+ </span><span class=\"oid alone\">1.3.6.1.4.1.99999.2</span></div>",
            overview);
        Assert.Contains("<div class=\"usage\">Server Authentication<span class=\"oid\">1.3.6.1.5.5.7.3.1</span></div>", overview);
    }

    [Fact]
    public async Task The_Readiness_Report_keeps_OIDs_only_and_its_warnings()
    {
        using AcmeServerHarness harness = Harness(
            new CertificateTemplateSpec("WebA"),
            new CertificateTemplateSpec("WebB"),
            new CertificateTemplateSpec("Badge") { ExtendedKeyUsages = ["1.3.6.1.4.1.99999.1"] });
        harness.ActiveDirectory.AddApplicationPolicy("1.3.6.1.4.1.99999.1", "Contoso Badge Reader");
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Contains("\"extendedKeyUsages\":[\"1.3.6.1.4.1.99999.1\"]", ready.Body);
        Assert.DoesNotContain("<span", ready.Body, StringComparison.Ordinal);
        Assert.Contains("TemplateSelectionAmbiguous", ready.Body);
    }
}
