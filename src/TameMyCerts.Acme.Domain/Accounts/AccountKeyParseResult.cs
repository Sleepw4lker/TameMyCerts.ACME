using System.Diagnostics.CodeAnalysis;

namespace TameMyCerts.Acme.Domain.Accounts;

/// <summary>
/// The outcome of reading a JWK: either an <see cref="AccountKey"/>, or the reason the key cannot
/// be one, worded for the client that sent it.
/// </summary>
public sealed record AccountKeyParseResult
{
    private AccountKeyParseResult(AccountKey? key, string? failure, bool disclosesPrivateKey = false)
    {
        Key = key;
        Failure = failure;
        DisclosesPrivateKey = disclosesPrivateKey;
    }

    /// <summary>The key that was read. Null when the JWK cannot be an Account key.</summary>
    public AccountKey? Key { get; }

    /// <summary>Why the JWK cannot be an Account key, worded for the client. Null when a key was read.</summary>
    public string? Failure { get; }

    /// <summary>Whether a key was read, in which case <see cref="Key"/> is set; otherwise <see cref="Failure"/> is.</summary>
    [MemberNotNullWhen(true, nameof(Key))]
    [MemberNotNullWhen(false, nameof(Failure))]
    public bool IsValid => Key is not null;

    /// <summary>
    /// Whether the JWK was refused because it carries its private key. A key named where only the
    /// Account's current key may stand, such as a keyChange object's <c>oldKey</c>, is refused for
    /// that as a bad public key rather than as a key that does not match.
    /// </summary>
    [MemberNotNullWhen(true, nameof(Failure))]
    public bool DisclosesPrivateKey { get; }

    /// <summary>A JWK that is an acceptable Account key.</summary>
    public static AccountKeyParseResult Valid(AccountKey key) => new(key, null);

    /// <summary>A JWK that cannot be an Account key, for the reason given.</summary>
    public static AccountKeyParseResult Invalid(string failure) => new(null, failure);

    /// <summary>A JWK refused because it carries the private key, for the reason given.</summary>
    public static AccountKeyParseResult DisclosingPrivateKey(string failure) => new(null, failure, disclosesPrivateKey: true);
}
