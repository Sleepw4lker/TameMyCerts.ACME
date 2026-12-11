using System.DirectoryServices.Protocols;
using System.Security.Principal;
using TameMyCerts.Acme.DirectoryServices.Discovery;

namespace TameMyCerts.Acme.DirectoryServices.Tests.Fakes;

/// <summary>
/// A forest as the bind that reads it sees it: the "Who am I?" answer, the accounts the Local
/// Security Authority translates (across every domain), and the objects the bound domain controller
/// holds, which it returns only for a base search on <c>&lt;SID=...&gt;</c>. Every search is recorded.
/// </summary>
internal sealed class FakeEnrollmentIdentityDirectory : IEnrollmentIdentityDirectory
{
    public string Answer { get; set; } = string.Empty;

    /// <summary>What <see cref="WhoAmI"/> throws instead of answering, when set.</summary>
    public Exception? WhoAmIFailure { get; set; }

    /// <summary>What <see cref="Translate"/> throws instead of translating, when set.</summary>
    public Exception? TranslateFailure { get; set; }

    /// <summary><c>DOMAIN\sAMAccountName</c> to SID, for every domain of the forest.</summary>
    public Dictionary<string, SecurityIdentifier> Accounts { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>The objects the bound domain controller holds, by SID.</summary>
    public Dictionary<SecurityIdentifier, PrincipalObject> Objects { get; } = [];

    /// <summary>What a search returns instead of the object it names, when set.</summary>
    public IReadOnlyList<PrincipalObject>? SearchAnswer { get; set; }

    public List<(string BaseDistinguishedName, SearchScope Scope)> Searches { get; } = [];

    public string WhoAmI() => WhoAmIFailure is null ? Answer : throw WhoAmIFailure;

    public SecurityIdentifier Translate(string accountName)
    {
        if (TranslateFailure is not null)
        {
            throw TranslateFailure;
        }

        return Accounts.TryGetValue(accountName, out SecurityIdentifier? sid)
            ? sid
            : throw new IdentityNotMappedException("Some or all identity references could not be translated.");
    }

    public IReadOnlyList<PrincipalObject> Search(string baseDistinguishedName, SearchScope scope)
    {
        Searches.Add((baseDistinguishedName, scope));

        if (SearchAnswer is not null)
        {
            return SearchAnswer;
        }

        const string prefix = "<SID=";

        if (scope is not SearchScope.Base || !baseDistinguishedName.StartsWith(prefix, StringComparison.Ordinal))
        {
            return [];
        }

        SecurityIdentifier sid = new(baseDistinguishedName[prefix.Length..^1]);

        return Objects.TryGetValue(sid, out PrincipalObject? found)
            ? [found]
            : throw new DirectoryOperationException("0000208D: NameErr: DSID-03100241, problem 2001 (NO_OBJECT), data 0");
    }
}
