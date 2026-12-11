using System.Diagnostics.CodeAnalysis;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Server.Protocol;

namespace TameMyCerts.Acme.Server.Accounts;

/// <summary>
/// The outcome of a key rollover: the Account under its new key, or the problem document that
/// refuses it — which, when another Account already is the new key, names that Account's URL
/// for the <c>Location</c> header RFC 8555 §7.3.5 asks for.
/// </summary>
public sealed record AccountKeyRolloverResult
{
    private AccountKeyRolloverResult(
        Account? account,
        AcmeProblem? problem,
        string? conflictingAccountUrl)
    {
        Account = account;
        Problem = problem;
        ConflictingAccountUrl = conflictingAccountUrl;
    }

    /// <summary>The Account under its new key, when the rollover went through or had already.</summary>
    public Account? Account { get; }

    /// <summary>The problem document that refuses the rollover, when it did not go through.</summary>
    public AcmeProblem? Problem { get; }

    /// <summary>
    /// The URL of the Account that already is the new key, for the <c>Location</c> header of a
    /// conflict.
    /// </summary>
    public string? ConflictingAccountUrl { get; }

    /// <summary>Whether the Account now has the new key.</summary>
    [MemberNotNullWhen(true, nameof(Account))]
    [MemberNotNullWhen(false, nameof(Problem))]
    public bool IsRolled => Account is not null;

    /// <summary>The Account has the new key.</summary>
    public static AccountKeyRolloverResult Rolled(Account account) => new(account, null, null);

    /// <summary>The rollover is refused with this problem, and nothing changed.</summary>
    public static AccountKeyRolloverResult Refused(AcmeProblem problem) => new(null, problem, null);

    /// <summary>Another Account already is the new key; the client is pointed at it (RFC 8555 §7.3.5).</summary>
    public static AccountKeyRolloverResult Conflict(AcmeProblem problem, string conflictingAccountUrl) =>
        new(null, problem, conflictingAccountUrl);
}
