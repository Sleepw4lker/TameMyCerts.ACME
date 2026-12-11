using System.Globalization;
using System.Net;
using System.Text;
using TameMyCerts.Acme.Domain.Directory;

namespace TameMyCerts.Acme.Server.Protocol;

/// <summary>
/// What the ACME Server's HTML pages (the landing page and the
/// profile pages) have in common: the document frame, links, and how an extended key usage is shown.
/// </summary>
/// <remarks>
/// Every piece of text that comes from Active Directory, which an administrator writes, goes through
/// <see cref="Encode"/> before it is part of the markup; nothing here emits a script, a
/// <c>style</c> attribute or a resource from outside.
/// </remarks>
internal static class HtmlPage
{
    /// <summary>The media type every page is answered with.</summary>
    public const string ContentType = "text/html; charset=utf-8";

    /// <summary>The start of a page: the document up to the opening of its <c>main</c> element.</summary>
    public static StringBuilder Begin(string title)
    {
        StringBuilder page = new();

        page.AppendLine("<!DOCTYPE html>");
        page.AppendLine("<html lang=\"en\">");
        page.AppendLine("<head>");
        page.AppendLine("<meta charset=\"utf-8\">");
        page.AppendLine("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
        page.AppendLine(CultureInfo.InvariantCulture, $"<title>{Encode(title)}</title>");
        page.AppendLine(HtmlPageStyle.StyleElement);
        page.AppendLine("</head>");
        page.AppendLine("<body>");
        page.AppendLine("<main>");

        return page;
    }

    /// <summary>The end of a page, which is the page.</summary>
    public static string End(StringBuilder page)
    {
        page.AppendLine("</main>");
        page.AppendLine("</body>");
        page.AppendLine("</html>");

        return page.ToString();
    }

    /// <summary>The text as markup, with nothing in it that could be taken for markup.</summary>
    public static string Encode(string text) => WebUtility.HtmlEncode(text);

    /// <summary>A link; the address is a URL this ACME Server built or the administrator configured, and is encoded all the same.</summary>
    public static string Link(string url, string text) =>
        $"<a href=\"{Encode(url)}\">{Encode(text)}</a>";

    /// <summary>The sentence before the link in <see cref="Advisory"/>.</summary>
    internal const string AdvisoryLead = "<strong>Do not set a profile in your ACME client</strong> unless your PKI administrators tell you to. A client that names none is given its profile by the ACME Server (see ";

    /// <summary>The sentence after the link in <see cref="Advisory"/>.</summary>
    internal const string AdvisoryTail = "), and is moved to the successor when the PKI administrators replace a profile. A client that names a profile stays on it, and its renewals fail once that profile is withdrawn.";

    /// <summary>
    /// The highlighted advice, shared by the landing page and every profile page, against naming a
    /// profile: a client that names none follows the PKI administrators when they replace a profile.
    /// </summary>
    /// <param name="urls">Builds the link to the profile selection section, which works from any page.</param>
    public static string Advisory(AcmeUrls urls) =>
        "<p class=\"advisory\">" + AdvisoryLead + Link(urls.ProfileSelection, "Profile selection") + AdvisoryTail + "</p>";

    /// <summary>The usage inside a sentence: "name (OID)" with the OID muted, or the OID alone when no name is known.</summary>
    public static string Usage(ExtendedKeyUsage usage) => usage.Name is null
        ? $"<span class=\"oid\">{Encode(usage.Oid)}</span>"
        : $"{Encode(usage.Name)} <span class=\"oid\">({Encode(usage.Oid)})</span>";

    /// <summary>The usage as a block, the name first and the muted OID below it; the OID alone when no name is known.</summary>
    // Stryker disable once Conditional: WebUtility.HtmlEncode gives null for no name, which the concatenation writes as nothing
    public static string UsageBlock(ExtendedKeyUsage usage, bool joined) =>
        "<div class=\"usage\">" + (joined ? "<span class=\"plus\">+ </span>" : string.Empty)
        + (usage.Name is null ? string.Empty : Encode(usage.Name))
        + $"<span class=\"oid{(usage.Name is null ? " alone" : string.Empty)}\">{Encode(usage.Oid)}</span></div>";

    /// <summary>
    /// The usages a request asks for, inside a sentence: each as "name (OID)", joined with "+"; for the
    /// first default row, which asks for none, "no usages, or" Server Authentication.
    /// </summary>
    public static string Usages(TemplateSelectionEntry entry) => entry.ExtendedKeyUsages.Count is 0
        ? "no usages, or " + Usage(entry.Names.Resolve(ExtendedKeyUsageNames.ServerAuthentication))
        : string.Join(" + ", entry.Usages.Select(Usage));
}
