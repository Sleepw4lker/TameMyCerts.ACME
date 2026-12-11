using System.Diagnostics.CodeAnalysis;
using System.Security.Principal;

namespace TameMyCerts.Acme.DirectoryServices.Discovery;

/// <summary>
/// Reads the answer of the LDAP "Who am I?" operation (RFC 4532) as Active Directory gives it.
/// </summary>
/// <remarks>
/// For a Windows security principal the directory answers <c>u:</c> followed by either
/// <c>DOMAIN\sAMAccountName</c> or the principal's SID in string form ([MS-ADTS] 3.1.1.3.4.2.4).
/// Anything else (an empty answer for an unauthenticated bind, the <c>dn:</c> form of AD LDS, a
/// name without its domain) names nothing this ACME Server can identify unambiguously: a
/// <c>sAMAccountName</c> is unique within its domain only, so the domain is part of the name.
/// </remarks>
public static class WhoAmIAuthorizationId
{
    private const string UserPrefix = "u:";
    private const string SidPrefix = "S-1-";

    /// <summary>
    /// The account the answer names, and its SID when the answer carries one, or false when the
    /// answer names no Windows security principal.
    /// </summary>
    /// <param name="authorizationId">The operation's response value, decoded as UTF-8.</param>
    /// <param name="accountName">The principal as the directory named it, without the <c>u:</c>: <c>DOMAIN\sAMAccountName</c> or a SID.</param>
    /// <param name="sid">
    /// The principal's SID when the answer is one; null when the answer is <c>DOMAIN\sAMAccountName</c>,
    /// which is then translated to its SID with the domain kept.
    /// </param>
    public static bool TryParse(
        string authorizationId,
        [NotNullWhen(true)] out string? accountName,
        out SecurityIdentifier? sid)
    {
        accountName = null;
        sid = null;

        if (!authorizationId.StartsWith(UserPrefix, StringComparison.Ordinal))
        {
            return false;
        }

        string principal = authorizationId[UserPrefix.Length..];

        if (principal.StartsWith(SidPrefix, StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                sid = new SecurityIdentifier(principal);
            }
            catch (ArgumentException)
            {
                return false;
            }

            accountName = principal;

            return true;
        }

        // A sAMAccountName cannot contain a backslash, so the first one separates the domain.
        int separator = principal.IndexOf('\\', StringComparison.Ordinal);

        if (separator <= 0 || separator == principal.Length - 1)
        {
            return false;
        }

        accountName = principal;

        return true;
    }
}
