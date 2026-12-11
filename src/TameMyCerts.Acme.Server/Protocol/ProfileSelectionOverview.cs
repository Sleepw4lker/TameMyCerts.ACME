using System.Globalization;
using System.Text;
using TameMyCerts.Acme.Domain.Directory;

namespace TameMyCerts.Acme.Server.Protocol;

/// <summary>
/// The overview of where every request that names no profile lands, as the landing page shows it:
/// the matrix of usage rows by key classes, each cell linking to the profile page it names, and
/// what is always refused.
/// </summary>
/// <remarks>
/// Written for the client operator who wonders which profile their client will get. It is public
/// like the profile pages, because it says nothing they do not: each template's key and usages are
/// on its page already, and this only puts them side by side. The warnings an administrator acts
/// on (<c>TemplateSelectionAmbiguous</c>, <c>SupersededTemplateStillSelected</c>,
/// <c>NoDefaultSelection</c>) are not here; they stay in the Readiness Report, which is restricted.
/// Every piece of text that comes from a Certificate Template is encoded.
/// </remarks>
internal static class ProfileSelectionOverview
{
    /// <summary>The most columns the stylesheet has a width class for; a wider matrix scrolls at this width.</summary>
    private const int MaximumColumnClass = 8;

    /// <summary>What the landing page says under the heading of its profile selection section.</summary>
    internal static void Append(StringBuilder page, TemplateSelectionTable table, AcmeUrls urls)
    {
        page.AppendLine("<p>Which profile a client gets when it names none, as recommended: the ACME Server chooses it from the " +
            "extended key usages the certificate request asks for (the rows) and the key the client brings (the " +
            "columns). Find your client's row and column to see the profile it will be issued from.</p>");

        if (table.IsEmpty)
        {
            page.AppendLine("<p>No profile is offered, so every request is refused.</p>");

            return;
        }

        AppendMatrix(page, table, urls);
        page.AppendLine("<p class=\"muted\">Every other request is refused, for example RSA keys below the smallest size listed, " +
            "curves no profile accepts and sets of usages no profile offers.</p>");
    }

    private static void AppendMatrix(StringBuilder page, TemplateSelectionTable table, AcmeUrls urls)
    {
        List<string> keys = [.. table.Entries.Select(entry => entry.Key).Distinct(StringComparer.Ordinal)];

        page.AppendLine("<div class=\"scroll\">");
        // Every column is equally wide, the row header column too. A style attribute is not allowed,
        // so the table's least width comes from a class for its number of columns, capped where the
        // stylesheet stops.
        page.AppendLine(CultureInfo.InvariantCulture, $"<table class=\"matrix cols-{Math.Min(keys.Count + 1, MaximumColumnClass)}\">");
        page.Append("<thead><tr><th scope=\"col\">Request asks for</th>");

        foreach (string key in keys)
        {
            page.Append("<th scope=\"col\">").Append(HtmlPage.Encode(key)).Append("</th>");
        }

        page.AppendLine("</tr></thead>");
        page.AppendLine("<tbody>");

        foreach (IGrouping<string, TemplateSelectionEntry> row in table.Entries.GroupBy(entry => entry.UsageText, StringComparer.Ordinal))
        {
            // Stryker disable once Linq: a group GroupBy makes always holds an entry, so FirstOrDefault returns the same one
            TemplateSelectionEntry first = row.First();

            page.Append("<tr><th scope=\"row\">");
            AppendUsages(page, first);

            if (!first.IsDefault)
            {
                page.Append("<span class=\"tag\">special purpose</span>");
            }

            page.Append("</th>");

            foreach (TemplateSelectionEntry cell in row)
            {
                AppendCell(page, cell, urls);
            }

            page.AppendLine("</tr>");
        }

        page.AppendLine("</tbody>");
        page.AppendLine("</table>");
        page.AppendLine("</div>");
        page.AppendLine("<p class=\"muted\">A cell reading \"refused: ambiguous\" means two profiles fit equally well, and the ACME " +
            "Server does not guess between them. Ask your PKI administrators to resolve it. Until then, a client can " +
            "be issued a certificate only by naming one of them, which ties it to that profile. A profile marked fallback was chosen because none " +
            "offers exactly what the request asks for, and the other of Server Authentication, and Server and Client " +
            "Authentication, was taken instead.</p>");
    }

    /// <summary>The row header: each usage as its name with the OID muted below it, the first default row as "no usages, or Server Authentication".</summary>
    private static void AppendUsages(StringBuilder page, TemplateSelectionEntry row)
    {
        if (row.ExtendedKeyUsages.Count is 0)
        {
            page.Append("<div class=\"lead\">No usages, or</div>");
            page.Append(HtmlPage.UsageBlock(row.Names.Resolve(ExtendedKeyUsageNames.ServerAuthentication), joined: false));

            // Stryker disable once Statement: a row with no usages has none for the loop below, so going on appends nothing
            return;
        }

        bool joined = false;

        foreach (ExtendedKeyUsage usage in row.Usages)
        {
            page.Append(HtmlPage.UsageBlock(usage, joined));
            joined = true;
        }
    }

    // The outcome is always said in words as well as shown in colour.
    private static void AppendCell(StringBuilder page, TemplateSelectionEntry cell, AcmeUrls urls)
    {
        switch (cell.Outcome)
        {
            case TemplateSelectionOutcome.Selected:
                page.Append("<td class=\"selected\">").Append(ProfileLink(cell.CertificateTemplates[0], urls));

                if (cell.Fallback)
                {
                    page.Append(" <span class=\"tag\">fallback</span>");
                }

                break;
            case TemplateSelectionOutcome.Ambiguous:
                page.Append("<td class=\"ambiguous\">refused: ambiguous (")
                    .Append(string.Join(", ", cell.CertificateTemplates.Select(name => ProfileLink(name, urls))))
                    .Append(')');

                break;
            default:
                page.Append("<td class=\"refused\">refused");

                break;
        }

        page.Append("</td>");
    }

    private static string ProfileLink(string name, AcmeUrls urls) => HtmlPage.Link(urls.Profile(name), name);
}
