using System.Globalization;
using System.Text;
using TameMyCerts.Acme.Domain.Directory;

namespace TameMyCerts.Acme.Server.Protocol;

/// <summary>
/// The page a Profile's URL in <c>meta.profiles</c> points to: what an operator opens to see which
/// Certificate Template a name stands for and which key to generate (draft-ietf-acme-profiles-02,
/// ADR 0050).
/// </summary>
/// <remarks>
/// Minimal HTML with no script or external resource, and one shared inline stylesheet that the Content-Security-Policy allows by its hash. Every piece of text that comes from a
/// Certificate Template, which an administrator writes and an ACME client never sees until now, is
/// HTML-encoded: the page is the one place the ACME Server answers with markup, and a template's
/// <c>displayName</c> must not become part of it.
/// </remarks>
public static class ProfilePage
{
    /// <summary>The media type the page is answered with.</summary>
    public const string ContentType = HtmlPage.ContentType;

    /// <summary>
    /// Forbids everything but the page's own markup and its one hashed stylesheet
    /// (<see cref="HtmlPageStyle"/>), so that nothing a template says could load or run anything even
    /// if it were not encoded.
    /// </summary>
    public static string ContentSecurityPolicy => HtmlPageStyle.ContentSecurityPolicy;

    /// <summary>The page for a Servable Certificate Template.</summary>
    /// <param name="template">The template.</param>
    /// <param name="chosenFor">Every request that names no profile that the template is chosen for; empty when it wins nothing.</param>
    /// <param name="names">The names the template's extended key usages go by.</param>
    /// <param name="urls">Builds the links to the other pages.</param>
    public static string For(
        CertificateTemplate template,
        IReadOnlyList<TemplateSelectionEntry> chosenFor,
        ExtendedKeyUsageNames names,
        AcmeUrls urls)
    {
        var profile = Profile.Of(template);
        string name = HtmlPage.Encode(profile.Name);
        StringBuilder page = HtmlPage.Begin(profile.Name);

        page.AppendLine(CultureInfo.InvariantCulture, $"<h1>{name}</h1>");
        page.AppendLine(CultureInfo.InvariantCulture, $"<p>{HtmlPage.Encode(profile.Description)}</p>");
        page.AppendLine(HtmlPage.Advisory(urls));
        page.AppendLine("<dl class=\"facts\">");
        page.AppendLine(CultureInfo.InvariantCulture, $"<dt>Profile name</dt><dd>{name}</dd>");
        page.AppendLine(CultureInfo.InvariantCulture, $"<dt>Key</dt><dd>{HtmlPage.Encode(template.Key.Describe())}</dd>");
        page.AppendLine("<dt>Extended key usages</dt><dd>" + string.Join(
            ", ",
            template.ExtendedKeyUsages.Order(StringComparer.Ordinal).Select(oid => HtmlPage.Usage(names.Resolve(oid)))) + "</dd>");
        string? validity = DescribeValidityPeriod(template.ValidityPeriod);

        if (validity is not null)
        {
            page.AppendLine(CultureInfo.InvariantCulture, $"<dt>Validity period</dt><dd>{HtmlPage.Encode(validity)}</dd>");
        }

        page.AppendLine("</dl>");

        if (chosenFor.Count > 0)
        {
            string requests = string.Join("; ", chosenFor.Select(entry => $"{HtmlPage.Usages(entry)} with {HtmlPage.Encode(entry.KeyPhrase)}"));

            page.AppendLine(CultureInfo.InvariantCulture, $"<p class=\"chosen\">Chosen for clients that name no profile and ask for: {requests}.</p>");
        }

        page.AppendLine("<p class=\"links\">" + HtmlPage.Link(urls.ProfileSelection, "Profile selection")
            + " " + HtmlPage.Link(urls.Base, "ACME Server home") + "</p>");

        if (validity is not null)
        {
            page.AppendLine("<p class=\"muted\">The Certification Authority's own validity period setting can shorten this period.</p>");
        }

        return HtmlPage.End(page);
    }

    // The units the Certificate Templates console offers, a year being 365 days: the period is
    // written in the largest unit it is a whole number of.
    private static readonly (long Seconds, string Unit)[] s_units =
    [
        (365 * 24 * 3600L, "year"),
        (7 * 24 * 3600L, "week"),
        (24 * 3600L, "day"),
        (3600L, "hour"),
        (60L, "minute"),
    ];

    /// <summary>The period in the largest whole unit ("5 years", "6 weeks", "90 days"), or null when it is under a second or absent.</summary>
    private static string? DescribeValidityPeriod(TimeSpan? period)
    {
        long seconds = (long)(period?.TotalSeconds ?? 0);

        if (seconds < 1)
        {
            return null;
        }

        foreach ((long unitSeconds, string unit) in s_units)
        {
            if (seconds % unitSeconds is 0)
            {
                long count = seconds / unitSeconds;

                return Counted(count, unit);
            }
        }

        return Counted(seconds, "second");
    }

    private static string Counted(long count, string unit) =>
        string.Create(CultureInfo.InvariantCulture, $"{count} {unit}{(count is 1 ? string.Empty : "s")}");
}
