using System.Security.Principal;
using TameMyCerts.Acme.DirectoryServices.Ports;

namespace TameMyCerts.Acme.DirectoryServices.Discovery;

/// <summary>
/// The set of SIDs the Enroll check is evaluated against when the directory has said who the
/// Enrollment Identity is: what a domain controller, or the Certification Authority, would hold in
/// the token it builds for that principal's network logon (ADR 0054).
/// </summary>
internal static class DirectoryToken
{
    /// <summary>
    /// The SIDs every network logon of a domain principal carries beside its own and its groups:
    /// Everyone, Authenticated Users, Network, and This Organization for an account of the same
    /// forest, which the Enrollment Identity is. A Certificate Template may grant Enroll to any of
    /// them, and so may a Certification Authority on itself, and the Certification Authority would honour it.
    /// </summary>
    private static readonly SecurityIdentifier[] s_networkLogon =
    [
        new(WellKnownSidType.WorldSid, null),
        new(WellKnownSidType.AuthenticatedUserSid, null),
        new(WellKnownSidType.NetworkSid, null),
        new(WellKnownSidType.ThisOrganizationSid, null),
    ];

    /// <summary>The principal's own SID, every group the directory expands it to, and the SIDs of a network logon.</summary>
    public static IReadOnlySet<SecurityIdentifier> Of(DirectoryPrincipal principal)
    {
        HashSet<SecurityIdentifier> token = [principal.ObjectSid, .. principal.TokenGroups, .. s_networkLogon];

        return token;
    }
}
