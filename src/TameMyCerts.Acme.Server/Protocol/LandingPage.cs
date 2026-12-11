using System.Text;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Validation;

namespace TameMyCerts.Acme.Server.Protocol;

/// <summary>
/// The page at the root of the ACME Server's base URL, for the person who opens it in a browser:
/// what it is, the directory URL to configure a client with, the profiles on offer, and where a
/// client that names none lands.
/// </summary>
/// <remarks>
/// <para>
/// ACME clients never request the root, so the page changes nothing they see. It says only what the
/// directory and the profile pages say already, in the same words, and so is public like them. It
/// names no product version, which would help someone choosing an attack, and links no Readiness
/// Report, which is restricted. The explanation of what the server is, is fixed product text and
/// has no setting.
/// </para>
/// <para>
/// Built like <see cref="ProfilePage"/>: minimal HTML with no script or external resource, the one
/// shared hashed stylesheet, and every piece of text that comes from a Certificate Template
/// encoded. The addresses that are not this server's own are the Terms of Service URL and the
/// privacy policy URL, which the administrator configured and which are shown only when set. The
/// Data protection section is generated from the settings in force and says nothing about the PKI.
/// </para>
/// </remarks>
public static class LandingPage
{
    private const string Caption = "The TameMyCerts ACME Server";

    /// <summary>The types the page can describe, in the order it lists them.</summary>
    private static readonly string[] s_knownTypes =
    [
        Dns01ChallengeValidator.ChallengeType,
        DnsPersist01ChallengeValidator.ChallengeType,
        Http01ChallengeValidator.ChallengeType,
        TlsAlpn01ChallengeValidator.ChallengeType,
    ];

    /// <summary>
    /// The highlighted notice below the directory URL: the server warns nobody of an expiring
    /// certificate, so the client has to renew by itself. It links nothing.
    /// </summary>
    internal const string RenewalNotice =
        "<p class=\"renewal\"><strong>Renewal is your client's job.</strong> This server sends no expiry warnings. " +
        "Use an ACME client that supports renewal information (ARI, RFC 9773), so that it renews when the server tells it to.</p>";

    /// <summary>The media type the page is answered with.</summary>

    public const string ContentType = HtmlPage.ContentType;

    /// <summary>Forbids everything but the page's own markup and its one hashed stylesheet.</summary>
    public static string ContentSecurityPolicy => HtmlPageStyle.ContentSecurityPolicy;

    /// <summary>The page for the profiles the directory offers now.</summary>
    /// <param name="profiles">The Servable profiles, ordered by name; empty when the directory offers none.</param>
    /// <param name="table">Where requests that name no profile land.</param>
    /// <param name="urls">Builds the URLs the page shows and links to.</param>
    /// <param name="offered">The challenge types this deployment offers, read live.</param>
    /// <param name="issuers">The issuer domain names a <c>dns-persist-01</c> record must name.</param>
    /// <param name="dataProtection">The settings in force that the Data protection section describes.</param>
    public static string For(
        IReadOnlyList<Profile> profiles,
        TemplateSelectionTable table,
        AcmeUrls urls,
        OfferedChallengeTypes offered,
        DnsPersistIssuers issuers,
        DataProtectionFacts dataProtection)
    {
        StringBuilder page = HtmlPage.Begin(Caption);

        page.AppendLine("<h1>" + Caption + "</h1>");
        page.AppendLine("<p>It is an ACME Server (RFC 8555) and issues certificates from the organisation's " +
            "Active Directory Certificate Services to ACME clients such as certbot, Posh-ACME and simple-acme.</p>");

        page.AppendLine("<h2>Directory URL</h2>");
        page.AppendLine("<p>Give this URL to your ACME client:</p>");
        page.AppendLine("<p><code class=\"url\">" + HtmlPage.Encode(urls.DirectoryUrl) + "</code></p>");
        page.AppendLine("<p class=\"muted\">The User Guide chapter \"Onboarding an ACME client\" has a page for each client " +
            "that is tested against this server, with the settings it needs.</p>");
        page.AppendLine(RenewalNotice);

        page.AppendLine("<h2>Profiles</h2>");
        AppendProfiles(page, profiles, urls);

        page.AppendLine("<section id=\"" + AcmeUrls.ProfileSelectionFragment + "\">");
        page.AppendLine("<h2>Profile selection</h2>");
        ProfileSelectionOverview.Append(page, table, urls);
        page.AppendLine("</section>");

        page.AppendLine("<h2>Challenge types</h2>");
        AppendChallengeTypes(page, offered, issuers);

        if (urls.TermsOfService is string termsOfService)
        {
            page.AppendLine("<h2>Terms of service</h2>");
            page.AppendLine("<p>" + HtmlPage.Link(termsOfService, termsOfService) + "</p>");
        }

        DataProtectionSection.Append(page, dataProtection, urls);

        return HtmlPage.End(page);
    }

    /// <summary>
    /// What proving control takes for each type this deployment offers, in the words of the User
    /// Guide's chapter on challenge types, in the order of the type names. A type that is
    /// implemented and not offered is not mentioned.
    /// </summary>
    private static void AppendChallengeTypes(StringBuilder page, OfferedChallengeTypes offered, DnsPersistIssuers issuers)
    {
        page.AppendLine("<p>A client proves control of each name in its order with one of these:</p>");
        page.AppendLine("<dl class=\"facts\">");

        foreach (string type in s_knownTypes.Where(offered.Offers))
        {
            page.AppendLine("<dt><code>" + HtmlPage.Encode(type) + "</code></dt><dd>" + Instruction(type, issuers) + "</dd>");
        }

        page.AppendLine("</dl>");
    }

    private static string Instruction(string type, DnsPersistIssuers issuers) => type switch
    {
        Dns01ChallengeValidator.ChallengeType =>
            "Publish a TXT record at <code>_acme-challenge.&lt;name&gt;</code> whose value is the base64url-encoded " +
            "SHA-256 digest of the Key Authorization.",
        DnsPersist01ChallengeValidator.ChallengeType =>
            "Publish once a TXT record at <code>_validation-persist.&lt;name&gt;</code> that names " +
            (issuers.Names.Count is 1 ? "the issuer domain name " : "one of the issuer domain names ") +
            string.Join(", ", issuers.Names.Select(name => "<code>" + HtmlPage.Encode(name) + "</code>")) +
            " and binds the name to your Account.",
        Http01ChallengeValidator.ChallengeType =>
            "Serve the Key Authorization over HTTP on port 80 of the Identifier's host.",
        _ =>
            "Answer on port 443 of the Identifier's host with the validation certificate.",
    };

    private static void AppendProfiles(StringBuilder page, IReadOnlyList<Profile> profiles, AcmeUrls urls)
    {
        if (profiles.Count is 0)
        {
            page.AppendLine("<p>No profile is offered at the moment, so no certificate can be ordered.</p>");

            return;
        }

        page.AppendLine(HtmlPage.Advisory(urls));
        page.AppendLine("<dl class=\"facts\">");

        foreach (Profile profile in profiles)
        {
            page.AppendLine("<dt>" + HtmlPage.Link(urls.Profile(profile.Name), profile.Name) + "</dt><dd>"
                + HtmlPage.Encode(profile.Description) + "</dd>");
        }

        page.AppendLine("</dl>");
    }
}
