using System.Net;
using System.Text.RegularExpressions;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// What the landing page and a profile page say, word for word, for one fixed deployment, and that
/// every page is a complete document: the doctype and the character set first, every element it
/// opens closed again in order.
/// </summary>
/// <remarks>
/// The other page tests assert what a page says about one thing each. These read the whole page as
/// a browser shows it, so that a sentence lost from the middle of a paragraph, or a list item lost
/// from a section, fails here even where no other test looks.
/// </remarks>
public sealed partial class RenderedPagesTests
{
    private const string Client = CertificateTemplateSpec.ClientAuthentication;
    private const string Server = CertificateTemplateSpec.ServerAuthentication;

    /// <summary>The elements a browser starts a new line for; any other element is inline.</summary>
    private static readonly HashSet<string> s_blocks = new(StringComparer.Ordinal)
    {
        "html", "head", "title", "body", "main", "h1", "h2", "p", "dl", "dt", "dd", "section", "div", "table", "thead", "tbody", "tr", "th", "td",
    };

    /// <summary>The elements that have no end tag.</summary>
    private static readonly HashSet<string> s_voids = new(StringComparer.Ordinal) { "meta" };

    [GeneratedRegex("<style>.*?</style>", RegexOptions.Singleline)]
    private static partial Regex StyleElement();

    [GeneratedRegex("<(/?)([a-z0-9]+)[^>]*>|<!DOCTYPE html>")]
    private static partial Regex Tag();

    [GeneratedRegex("[ \t]+")]
    private static partial Regex Spaces();

    /// <summary>The deployment every exact page below is rendered for.</summary>
    private static AcmeServerHarness Deployment() =>
        new AcmeServerHarness()
            .WithCertificationAuthority(
                "CONTOSO-ISSUING-CA",
                new CertificateTemplateSpec("WebA") { DisplayName = "Web server A" },
                new CertificateTemplateSpec("WebB") { DisplayName = "Web server B" },
                new CertificateTemplateSpec("Both") { DisplayName = "Web server and client", ExtendedKeyUsages = [Server, Client] },
                new CertificateTemplateSpec("WebRsa") { DisplayName = "Web server RSA" }.ForRsa(),
                new CertificateTemplateSpec("MailRsa") { DisplayName = "Mail client RSA", ExtendedKeyUsages = [Client] }.ForRsa())
            .WithSetting("Acme:TermsOfServiceUrl", "https://pki.example.test/terms")
            .WithSetting("Acme:PrivacyPolicyUrl", "https://pki.example.test/privacy")
            .WithList("Acme:Validation:OfferedChallengeTypes", "http-01", "dns-01", "tls-alpn-01", "dns-persist-01")
            .WithList("Acme:Validation:DnsPersistIssuerDomainNames", "pki.contoso.test", "acme.fabrikam.test")
            .WithSetting("Acme:Issuance:RecordClientInRequest", "true")
            .WithSetting("Acme:Retention:AccountDormancy", "1095.00:00:00");

    private static async Task<string> GetAsync(AcmeServerHarness harness, string path)
    {
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        using HttpClient client = harness.CreateClient();

        return await client.GetStringAsync(path, TestContext.Current.CancellationToken);
    }

    /// <summary>
    /// The page as a browser shows its text: the stylesheet left out, a line for each block element,
    /// a space before each <c>span</c>, the entities decoded and the spaces collapsed.
    /// </summary>
    private static string RenderedText(string page)
    {
        string text = Tag().Replace(StyleElement().Replace(page, string.Empty), tag =>
            s_blocks.Contains(tag.Groups[2].Value) ? "\n"
            : tag.Groups[2].Value is "span" && tag.Groups[1].Value.Length is 0 ? " "
            : string.Empty);

        return string.Join(
            "\n",
            WebUtility.HtmlDecode(text).ReplaceLineEndings("\n").Split('\n')
                .Select(line => Spaces().Replace(line, " ").Trim())
                .Where(line => line.Length > 0));
    }

    /// <summary>The page is a complete HTML document in standards mode, and every element it opens is closed in order.</summary>
    private static void AssertWellFormed(string page)
    {
        Assert.StartsWith(
            "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n",
            page.ReplaceLineEndings("\n"),
            StringComparison.Ordinal);

        Stack<string> open = new();

        foreach (Match tag in Tag().Matches(StyleElement().Replace(page, "<style></style>")))
        {
            string name = tag.Groups[2].Value;

            if (name.Length is 0 || s_voids.Contains(name))
            {
                continue;
            }

            if (tag.Groups[1].Value.Length is 0)
            {
                open.Push(name);
            }
            else
            {
                Assert.True(open.Count > 0, $"</{name}> closes nothing");
                Assert.Equal(open.Pop(), name);
            }
        }

        Assert.Empty(open);
    }

    [Fact]
    public async Task The_landing_page_reads_exactly_so()
    {
        using AcmeServerHarness harness = Deployment();

        string page = await GetAsync(harness, "/");

        AssertWellFormed(page);
        Assert.Equal(
            """
            The TameMyCerts ACME Server
            The TameMyCerts ACME Server
            It is an ACME Server (RFC 8555) and issues certificates from the organisation's Active Directory Certificate Services to ACME clients such as certbot, Posh-ACME and simple-acme.
            Directory URL
            Give this URL to your ACME client:
            https://acme.example.test/acme/directory
            The User Guide chapter "Onboarding an ACME client" has a page for each client that is tested against this server, with the settings it needs.
            Renewal is your client's job. This server sends no expiry warnings. Use an ACME client that supports renewal information (ARI, RFC 9773), so that it renews when the server tells it to.
            Profiles
            Do not set a profile in your ACME client unless your PKI administrators tell you to. A client that names none is given its profile by the ACME Server (see Profile selection), and is moved to the successor when the PKI administrators replace a profile. A client that names a profile stays on it, and its renewals fail once that profile is withdrawn.
            Both
            Web server and client (ECDSA P-256)
            MailRsa
            Mail client RSA (RSA of at least 2048 bits)
            WebA
            Web server A (ECDSA P-256)
            WebB
            Web server B (ECDSA P-256)
            WebRsa
            Web server RSA (RSA of at least 2048 bits)
            Profile selection
            Which profile a client gets when it names none, as recommended: the ACME Server chooses it from the extended key usages the certificate request asks for (the rows) and the key the client brings (the columns). Find your client's row and column to see the profile it will be issued from.
            Request asks for
            RSA of at least 2048 bits
            ECDSA P-256
            No usages, or
            Server Authentication 1.3.6.1.5.5.7.3.1
            WebRsa
            refused: ambiguous (WebA, WebB)
            Server Authentication 1.3.6.1.5.5.7.3.1
            + Client Authentication 1.3.6.1.5.5.7.3.2
            WebRsa fallback
            Both
            Client Authentication 1.3.6.1.5.5.7.3.2
            special purpose
            MailRsa
            refused
            A cell reading "refused: ambiguous" means two profiles fit equally well, and the ACME Server does not guess between them. Ask your PKI administrators to resolve it. Until then, a client can be issued a certificate only by naming one of them, which ties it to that profile. A profile marked fallback was chosen because none offers exactly what the request asks for, and the other of Server Authentication, and Server and Client Authentication, was taken instead.
            Every other request is refused, for example RSA keys below the smallest size listed, curves no profile accepts and sets of usages no profile offers.
            Challenge types
            A client proves control of each name in its order with one of these:
            dns-01
            Publish a TXT record at _acme-challenge.<name> whose value is the base64url-encoded SHA-256 digest of the Key Authorization.
            dns-persist-01
            Publish once a TXT record at _validation-persist.<name> that names one of the issuer domain names pki.contoso.test, acme.fabrikam.test and binds the name to your Account.
            http-01
            Serve the Key Authorization over HTTP on port 80 of the Identifier's host.
            tls-alpn-01
            Answer on port 443 of the Identifier's host with the validation certificate.
            Terms of service
            https://pki.example.test/terms
            Data protection
            What this server stores about the people and machines that use it, and for how long:
            Accounts
            Deleted after 1,095 days in which the key of the Account signed nothing, and only if it holds no certificate that is still kept and no Order.
            Contact addresses
            Not stored. A client may send them; they are discarded.
            E-mail
            This server sends no e-mail, to a contact address or anyone else.
            Client address and User-Agent
            Written to the audit trail with the creation of an Account, the issuance of a certificate and a refused duplicate request, to record who asked. The audit trail is kept for as long as the log collection of the operator keeps it.
            Request at the Certification Authority
            The client address and User-Agent of the request that finalizes an Order are recorded in the certificate request at the Certification Authority, where they stay for as long as it keeps the request. The request also carries a correlation ID that links it to the audit trail.
            Names in certificates
            The names of an issued certificate are kept in its Issuance Record until the certificate expires plus 30 days. A certificate itself is kept by the Certification Authority.
            The privacy policy of the operator: https://pki.example.test/privacy
            """,
            RenderedText(page));
    }

    [Fact]
    public async Task A_profile_page_reads_exactly_so()
    {
        using AcmeServerHarness harness = Deployment();

        string page = await GetAsync(harness, "/profiles/Both");

        AssertWellFormed(page);
        Assert.Equal(
            """
            Both
            Both
            Web server and client (ECDSA P-256)
            Do not set a profile in your ACME client unless your PKI administrators tell you to. A client that names none is given its profile by the ACME Server (see Profile selection), and is moved to the successor when the PKI administrators replace a profile. A client that names a profile stays on it, and its renewals fail once that profile is withdrawn.
            Profile name
            Both
            Key
            ECDSA P-256
            Extended key usages
            Server Authentication (1.3.6.1.5.5.7.3.1), Client Authentication (1.3.6.1.5.5.7.3.2)
            Validity period
            1 year
            Chosen for clients that name no profile and ask for: Server Authentication (1.3.6.1.5.5.7.3.1) + Client Authentication (1.3.6.1.5.5.7.3.2) with ECDSA P-256 keys.
            Profile selection ACME Server home
            The Certification Authority's own validity period setting can shorten this period.
            """,
            RenderedText(page));
    }

    [Fact]
    public async Task One_issuer_domain_name_is_named_as_the_one_and_a_request_kept_from_the_Certification_Authority_says_so()
    {
        using AcmeServerHarness harness = Deployment()
            .WithList("Acme:Validation:DnsPersistIssuerDomainNames", "pki.contoso.test")
            .WithSetting("Acme:Issuance:RecordClientInRequest", "false");

        string text = RenderedText(await GetAsync(harness, "/"));

        Assert.Contains(
            "\nPublish once a TXT record at _validation-persist.<name> that names the issuer domain name pki.contoso.test and binds the name to your Account.\n",
            text);
        Assert.Contains(
            "\nRequest at the Certification Authority\n" +
            "The client address and User-Agent are not sent to the Certification Authority. The request carries a correlation ID that links it to the audit trail.\n",
            text);
    }

    [Fact]
    public async Task A_page_with_nothing_to_offer_and_a_profile_page_with_nothing_optional_are_complete_documents()
    {
        using AcmeServerHarness none = new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("Web") { EnrollPermitted = false });
        using AcmeServerHarness bare = new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("Web"),
            new CertificateTemplateSpec("Old") { ExpirationPeriod = null },
            new CertificateTemplateSpec("New") { SupersededTemplates = ["Old"] });

        AssertWellFormed(await GetAsync(none, "/"));
        AssertWellFormed(await GetAsync(bare, "/profiles/Old"));
    }

    [Fact]
    public async Task A_template_name_and_display_name_carrying_a_script_and_quotes_stay_text_on_every_page()
    {
        // Template names and display names are written by whoever may edit Certificate Templates
        // in Active Directory; on these public pages they must stay text, in attributes as well.
        const string name = "Web\"<script>alert(1)<script>";
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec(name) { DisplayName = "\"><script>alert(2)</script>" },
            new CertificateTemplateSpec("Other\"") { ExtendedKeyUsages = [Server, Client] });

        string landing = await GetAsync(harness, "/");
        string profile = await GetAsync(harness, "/profiles/" + Uri.EscapeDataString(name));
        string other = await GetAsync(harness, "/profiles/" + Uri.EscapeDataString("Other\""));

        string[] pages = [landing, profile, other];

        Assert.All(pages, page =>
        {
            Assert.DoesNotContain("<script", page, StringComparison.OrdinalIgnoreCase);
            AssertWellFormed(page);
        });
        Assert.Contains("<a href=\"https://acme.example.test/profiles/Web%22%3Cscript%3Ealert%281%29%3Cscript%3E\">Web&quot;&lt;script&gt;alert(1)&lt;script&gt;</a>", landing);
        Assert.Contains("<h1>Web&quot;&lt;script&gt;alert(1)&lt;script&gt;</h1>", profile);
        Assert.Contains("&quot;&gt;&lt;script&gt;alert(2)&lt;/script&gt;", profile);
        Assert.Contains("<title>Other&quot;</title>", other);
    }
}
