using System.Diagnostics.Tracing;
using System.Text.RegularExpressions;

namespace TameMyCerts.Acme.Server.Auditing;

/// <summary>
/// The manifest <see cref="AuditEventSource"/> generates for itself, as it is committed. The runtime
/// declares four keywords of its own in every manifest, Session0 to Session3. Events are written
/// without their bits (ADR 0027), so nothing would ever carry them; and they name nothing a
/// collector could filter on, which the Filter Current Log dialog would list among the families. The
/// declarations are left out of the manifest and its string table.
/// </summary>
public static partial class AuditChannelManifest
{
    [GeneratedRegex(@"^[ \t]*<(keyword name=""|string id=""keyword_)Session[0-3]""[^>]*/>\r?\n", RegexOptions.Multiline)]
    private static partial Regex SessionKeyword();

    /// <summary>
    /// The manifest of <see cref="AuditEventSource"/>, naming the resource library at the given path,
    /// without the runtime's session keywords.
    /// </summary>
    /// <param name="resourceLibraryPath">Where the compiled resource library will be installed.</param>
    public static string Generate(string resourceLibraryPath) =>
        SessionKeyword().Replace(
            EventSource.GenerateManifest(typeof(AuditEventSource), resourceLibraryPath, EventManifestOptions.AllowEventSourceOverride)!,
            string.Empty);
}
