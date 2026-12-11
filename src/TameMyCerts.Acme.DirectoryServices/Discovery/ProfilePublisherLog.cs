using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain.Directory;

namespace TameMyCerts.Acme.DirectoryServices.Discovery;

/// <summary>
/// One Servable Profile and the Certification Authorities that serve it, as the line that names
/// them reads: the key a change is recognised by, so that a different set is a different key.
/// </summary>
internal sealed record ProfileServedBy(string Profile, string CertificationAuthorities);

/// <summary>
/// Writes, at Information, which Certification Authorities serve each Servable Profile: once for
/// every Profile after a start, and afterwards only for a Profile whose set of serving
/// Certification Authorities changed, a Profile that became Servable included.
/// </summary>
/// <remarks>
/// <para>
/// This is the Diagnostic Log's and not the Profile page's, since which Certification Authorities
/// exist is not published to anonymous callers. A Profile that stops being Servable is not written
/// here: the Audit Event and the Warnings for a Published Template that stopped being Servable
/// already say so.
/// </para>
/// <para>
/// The memory is this instance's, held for the process's life, and it sees each judged view in
/// turn; a refresh that could not read the directory is not judged, so it changes nothing here.
/// </para>
/// </remarks>
internal sealed partial class ProfilePublisherLog(ILogger logger)
{
    private readonly ChangeTracker<ProfileServedBy> _tracker = new();

    /// <summary>Takes the Profiles a view offers and writes those whose serving Certification Authorities differ from the observation before.</summary>
    public void Report(DiscoveryView view)
    {
        IEnumerable<ProfileServedBy> serving = view.ServableTemplates
            .Select(template => new ProfileServedBy(
                template.Name,
                string.Join(", ", view.PublishersOf(template.Oid).Select(name => $"\"{name}\""))));

        foreach (ProfileServedBy profile in _tracker.Observe(serving).Appeared)
        {
            LogProfileServed(logger, profile.Profile, profile.CertificationAuthorities);
        }
    }

    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Profile \"{Profile}\" is served by Certification Authorities {CertificationAuthorities}.")]
    private static partial void LogProfileServed(ILogger logger, string profile, string certificationAuthorities);
}
