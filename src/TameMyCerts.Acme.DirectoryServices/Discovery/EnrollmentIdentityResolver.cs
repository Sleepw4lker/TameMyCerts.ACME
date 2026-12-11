using System.ComponentModel;
using System.DirectoryServices.Protocols;
using System.Security.Principal;
using TameMyCerts.Acme.DirectoryServices.Ports;

namespace TameMyCerts.Acme.DirectoryServices.Discovery;

/// <summary>
/// Who the bind is, as the directory says, and the groups it expands that principal to (ADR 0054).
/// </summary>
/// <remarks>
/// <para>
/// The principal is identified by its SID, never searched for by name: the "Who am I?" answer
/// carries the SID, or a <c>DOMAIN\sAMAccountName</c> that the Local Security Authority translates
/// with its domain. A <c>sAMAccountName</c> is unique within one domain only, so a search by it under
/// the bound domain controller's domain could find a same-named account of another domain and check
/// Enroll as that one. Under the Application Pool Identity the answer names the machine account,
/// <c>DOMAIN\HOST$</c>, which is what the Certification Authority sees too.
/// </para>
/// <para>
/// The object is then read with a base-scope search on <c>&lt;SID=...&gt;</c>, the only scope
/// <c>tokenGroups</c>, a constructed attribute, is returned for. Anything that stops it (an answer
/// naming no principal, a name that does not translate, no object or another object) is returned as
/// the reason, and the catalog falls back to the process token; there is no second way of finding
/// the object.
/// </para>
/// </remarks>
public static class EnrollmentIdentityResolver
{
    /// <summary>The Enrollment Identity as the directory sees it, or null and the reason it could not be resolved.</summary>
    public static (DirectoryPrincipal? Principal, string? Unresolved) Resolve(IEnrollmentIdentityDirectory directory)
    {
        try
        {
            string authorizationId = directory.WhoAmI();

            if (!WhoAmIAuthorizationId.TryParse(authorizationId, out string? accountName, out SecurityIdentifier? sid))
            {
                return (null, $"The directory answered the Who am I operation with '{authorizationId}', which names no " +
                    "Windows security principal by its domain and name or by its SID.");
            }

            sid ??= directory.Translate(accountName);
            string baseDistinguishedName = $"<SID={sid.Value}>";

            IReadOnlyList<PrincipalObject> found = directory.Search(baseDistinguishedName, SearchScope.Base);

            if (found is not [PrincipalObject principal])
            {
                return (null, $"The directory returned {found.Count} objects for {baseDistinguishedName}, the account {accountName}; one was expected.");
            }

            if (principal.ObjectSid != sid)
            {
                return (null, $"The directory returned an object with the SID {principal.ObjectSid?.Value ?? "(none)"} " +
                    $"for {baseDistinguishedName}, the account {accountName}.");
            }

            return (new DirectoryPrincipal(accountName, sid, principal.TokenGroups), null);
        }
        catch (Exception exception) when (exception is DirectoryException or IdentityNotMappedException or Win32Exception)
        {
            return (null, exception.Message);
        }
    }
}
