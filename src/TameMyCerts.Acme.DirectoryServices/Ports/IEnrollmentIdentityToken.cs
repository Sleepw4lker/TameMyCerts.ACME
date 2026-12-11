using System.Security.Principal;

namespace TameMyCerts.Acme.DirectoryServices.Ports;

/// <summary>
/// The Enrollment Identity's own access token: the security identifiers the Enroll check is
/// evaluated against (ADR 0017).
/// </summary>
/// <remarks>
/// The adapter behind this port reads the process token and is excluded from coverage because it
/// contains no logic (ADR 0010).
/// </remarks>
public interface IEnrollmentIdentityToken
{
    /// <summary>The identity's own SID together with every group SID in its token.</summary>
    IReadOnlySet<SecurityIdentifier> SecurityIdentifiers { get; }
}
