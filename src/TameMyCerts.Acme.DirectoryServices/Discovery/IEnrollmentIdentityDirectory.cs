using System.DirectoryServices.Protocols;
using System.Security.Principal;

namespace TameMyCerts.Acme.DirectoryServices.Discovery;

/// <summary>
/// What resolving the Enrollment Identity asks of the bind that reads the directory, so that
/// <see cref="EnrollmentIdentityResolver"/> decides which object it reads and the LDAP adapter only
/// carries the requests out.
/// </summary>
public interface IEnrollmentIdentityDirectory
{
    /// <summary>The answer of the "Who am I?" operation (RFC 4532) on the bind, decoded as UTF-8.</summary>
    string WhoAmI();

    /// <summary>
    /// The SID of <c>DOMAIN\sAMAccountName</c>, as the host's Local Security Authority translates it,
    /// which keeps the domain. Throws <see cref="IdentityNotMappedException"/> when the name maps to
    /// no account, and a <see cref="System.ComponentModel.Win32Exception"/> when the lookup fails.
    /// </summary>
    SecurityIdentifier Translate(string accountName);

    /// <summary>The objects a search from <paramref name="baseDistinguishedName"/> in <paramref name="scope"/> returns, each with its SID and <c>tokenGroups</c>.</summary>
    IReadOnlyList<PrincipalObject> Search(string baseDistinguishedName, SearchScope scope);
}
