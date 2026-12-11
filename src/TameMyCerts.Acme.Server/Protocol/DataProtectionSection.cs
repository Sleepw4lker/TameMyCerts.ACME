using System.Globalization;
using System.Text;
using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Server.Protocol;

/// <summary>
/// What the ACME Server does with personal data, as the settings in force say it: the values the
/// landing page's Data protection section is generated from, so the section cannot drift from the
/// code.
/// </summary>
/// <param name="AccountDormancy">
/// <c>Acme:Retention:AccountDormancy</c>: how long an Account may go without its key signing a
/// request before it is deleted, if it holds no Issuance Record and no Order.
/// </param>
/// <param name="RecordClientInRequest">
/// <c>Acme:Issuance:RecordClientInRequest</c>: whether the client's source address and User-Agent
/// go to the Certification Authority with a submitted request.
/// </param>
public sealed record DataProtectionFacts(TimeSpan AccountDormancy, bool RecordClientInRequest);

/// <summary>
/// The "Data protection" section of the landing page: what the server stores about whoever uses it
/// and for how long, generated from <see cref="DataProtectionFacts"/> and the Issuance Record
/// retention constant, with the operator's privacy policy linked when one is configured.
/// </summary>
/// <remarks>
/// It discloses nothing about the PKI: no Certification Authority, template or Active Directory
/// detail, only how the data of a client is handled, which every client may know about itself. The
/// ACME Server names no controller; the operator's privacy policy does.
/// </remarks>
public static class DataProtectionSection
{
    /// <summary>Appends the section to the landing page.</summary>
    /// <param name="page">The page under construction.</param>
    /// <param name="facts">The settings the section describes.</param>
    /// <param name="urls">Supplies the privacy policy URL, if the operator configured one.</param>
    public static void Append(StringBuilder page, DataProtectionFacts facts, AcmeUrls urls)
    {
        page.AppendLine("<h2>Data protection</h2>");
        page.AppendLine("<p>What this server stores about the people and machines that use it, and for how long:</p>");
        page.AppendLine("<dl class=\"facts\">");

        Fact(page, "Accounts",
            "Deleted after " + Days(facts.AccountDormancy) + " in which the key of the Account signed nothing, and only " +
            "if it holds no certificate that is still kept and no Order.");
        Fact(page, "Contact addresses", "Not stored. A client may send them; they are discarded.");
        Fact(page, "E-mail", "This server sends no e-mail, to a contact address or anyone else.");
        Fact(page, "Client address and User-Agent",
            "Written to the audit trail with the creation of an Account, the issuance of a certificate and a " +
            "refused duplicate request, to record who asked. The audit trail is kept for as long as the log collection of the operator keeps it.");
        Fact(page, "Request at the Certification Authority",
            facts.RecordClientInRequest
                ? "The client address and User-Agent of the request that finalizes an Order are recorded in the " +
                  "certificate request at the Certification Authority, where they stay for as long as it keeps " +
                  "the request. The request also carries a correlation ID that links it to the audit trail."
                : "The client address and User-Agent are not sent to the Certification Authority. The request " +
                  "carries a correlation ID that links it to the audit trail.");
        Fact(page, "Names in certificates",
            "The names of an issued certificate are kept in its Issuance Record until the certificate expires " +
            "plus " + Days(IssuanceRecord.RetentionAfterExpiry) + ". A certificate itself is kept by the Certification Authority.");

        page.AppendLine("</dl>");

        if (urls.PrivacyPolicy is string privacyPolicy)
        {
            page.AppendLine("<p>The privacy policy of the operator: " + HtmlPage.Link(privacyPolicy, privacyPolicy) + "</p>");
        }
    }

    private static void Fact(StringBuilder page, string term, string description) =>
        page.AppendLine("<dt>" + HtmlPage.Encode(term) + "</dt><dd>" + HtmlPage.Encode(description) + "</dd>");

    private static string Days(TimeSpan period) =>
        Math.Floor(period.TotalDays).ToString("N0", CultureInfo.InvariantCulture) + " days";
}
