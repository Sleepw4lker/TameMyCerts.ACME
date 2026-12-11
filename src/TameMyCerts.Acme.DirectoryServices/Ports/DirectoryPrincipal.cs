using System.Security.Principal;

namespace TameMyCerts.Acme.DirectoryServices.Ports;

/// <summary>
/// The Enrollment Identity as the directory sees it: the security principal a bind is
/// authenticated as, and the groups the directory expands it to. What the Enroll check is
/// evaluated against (ADR 0054).
/// </summary>
/// <remarks>
/// This is not the process token. A service running as the Application Pool Identity holds a
/// token naming a virtual account and the host's local groups, and authenticates over the network
/// as the machine account; the directory, and the Certification Authority, see the latter, and so
/// must the Enroll check.
/// </remarks>
/// <param name="AccountName">The principal as the directory names it: <c>DOMAIN\sAMAccountName</c>, or its SID when the directory answered with one.</param>
/// <param name="ObjectSid">The principal's own SID.</param>
/// <param name="TokenGroups">
/// The <c>tokenGroups</c> attribute of the principal's object: every group it belongs to,
/// transitively, as the directory computes it for its own access checks.
/// </param>
public sealed record DirectoryPrincipal(
    string AccountName,
    SecurityIdentifier ObjectSid,
    IReadOnlyList<SecurityIdentifier> TokenGroups);
