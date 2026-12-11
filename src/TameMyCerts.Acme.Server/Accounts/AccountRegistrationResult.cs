using System.Diagnostics.CodeAnalysis;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Server.Protocol;

namespace TameMyCerts.Acme.Server.Accounts;

/// <summary>
/// The outcome of a newAccount: the Account the key is, created by this request or found
/// registered already, or the problem document that refuses the request.
/// </summary>
public sealed record AccountRegistrationResult
{
    private AccountRegistrationResult(Account account, bool isCreated)
    {
        Account = account;
        IsCreated = isCreated;
    }

    private AccountRegistrationResult(AcmeProblem problem)
    {
        Problem = problem;
    }

    /// <summary>The Account the key is, when the request is answered with it.</summary>
    public Account? Account { get; }

    /// <summary>Whether this request created the Account, which is answered 201 rather than 200.</summary>
    public bool IsCreated { get; }

    /// <summary>The problem document that refuses the request.</summary>
    public AcmeProblem? Problem { get; }

    /// <summary>Whether the request is answered with the Account.</summary>
    [MemberNotNullWhen(true, nameof(Account))]
    [MemberNotNullWhen(false, nameof(Problem))]
    public bool IsRegistered => Account is not null;

    /// <summary>This request created the Account.</summary>
    public static AccountRegistrationResult Created(Account account) => new(account, isCreated: true);

    /// <summary>The key is an Account already, which is returned as it is.</summary>
    public static AccountRegistrationResult Found(Account account) => new(account, isCreated: false);

    /// <summary>The request is refused with this problem, and nothing was written.</summary>
    public static AccountRegistrationResult Refused(AcmeProblem problem) => new(problem);
}
