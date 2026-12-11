using System.Buffers.Text;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using TameMyCerts.Acme.Domain;

namespace TameMyCerts.Acme.Validation;

/// <summary>How a TXT record at <c>_validation-persist.</c> reads for this ACME Server.</summary>
public enum DnsPersistRecordKind
{
    /// <summary>The record names no issuer this ACME Server advertises (or is not an issue-value at all): not for us, and skipped.</summary>
    ForAnotherIssuer,

    /// <summary>The record names an issuer this ACME Server advertises, and is not a record it can read.</summary>
    Malformed,

    /// <summary>A record for this ACME Server, readable.</summary>
    Readable,
}

/// <summary>
/// The TXT record of <c>dns-persist-01</c> (draft-ietf-acme-dns-persist-03 §4.1): an RFC 8659
/// issue-value naming the issuer, with the parameters <c>accounturi</c>, <c>policy</c> and
/// <c>persistUntil</c>.
/// </summary>
/// <param name="AccountUri">The hashed Account URI the record binds the name to.</param>
/// <param name="AllowsWildcard">Whether <c>policy=wildcard</c> is set, compared without regard to case.</param>
/// <param name="PersistUntilUtc">
/// The last second the record authorizes, or <see langword="null"/> when it has no end. A
/// <c>persistUntil</c> past the last second a <see cref="DateTime"/> can hold reads as
/// <see cref="DateTime.MaxValue"/>.
/// </param>
public sealed partial record DnsPersistRecord(string AccountUri, bool AllowsWildcard, DateTime? PersistUntilUtc)
{
    private const string AccountUriTag = "accounturi";
    private const string PolicyTag = "policy";
    private const string PersistUntilTag = "persistUntil";
    private const string WildcardPolicy = "wildcard";

    /// <summary>The name that stands for "any domain" in the hash: the opt-out form of §4.1.</summary>
    public const string DomainOmitted = "*";

    private static readonly long s_latestUnixSeconds = DateTimeOffset.MaxValue.ToUnixTimeSeconds();

    private static readonly HashSet<string> s_recognisedTags = new([AccountUriTag, PolicyTag, PersistUntilTag], StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// The hashed Account URI of §4.1 for one name, key and Account: the SHA-256 of the length of
    /// the name as one octet, the name, the key's thumbprint and the Account URL, as the draft
    /// writes it after the prefix.
    /// </summary>
    /// <param name="prefix">The directory's <c>accountHashPrefix</c>.</param>
    /// <param name="domainName">The name in lowercase A-label form, or <see cref="DomainOmitted"/>.</param>
    /// <param name="thumbprint">The RFC 7638 thumbprint of the Account key, 43 characters of base64url.</param>
    /// <param name="accountUrl">The Account's URL.</param>
    public static string HashedAccountUri(string prefix, string domainName, string thumbprint, string accountUrl)
    {
        byte[] input =
        [
            (byte)domainName.Length,
            .. Encoding.ASCII.GetBytes(domainName),
            .. Encoding.ASCII.GetBytes(thumbprint),
            .. Encoding.ASCII.GetBytes(accountUrl),
        ];

        return prefix + "sha-256/" + Base64Url.EncodeToString(SHA256.HashData(input));
    }

    /// <summary>
    /// Reads one TXT record. Unknown parameters are ignored, however often they appear (§4.1 item 1:
    /// "the server MUST ignore parameters whose names it does not recognize, including repeated
    /// occurrences of such parameters"); a recognised one that appears twice, in any case, makes the
    /// record malformed. A record that names this issuer
    /// and cannot be read is <see cref="DnsPersistRecordKind.Malformed"/> rather than skipped, so
    /// that a mistake in a record published for this ACME Server is told to the person who made it.
    /// </summary>
    /// <param name="text">
    /// The record's text, the strings of its RDATA joined. One pair of quotes around the whole
    /// text is removed first.
    /// </param>
    /// <param name="issuerDomainNames">The issuer domain names this ACME Server advertises.</param>
    /// <param name="record">The record, when it is <see cref="DnsPersistRecordKind.Readable"/>.</param>
    /// <param name="problem">What is wrong with the record, when it is <see cref="DnsPersistRecordKind.Malformed"/>.</param>
    public static DnsPersistRecordKind Read(
        string text,
        IReadOnlyCollection<string> issuerDomainNames,
        out DnsPersistRecord? record,
        out string? problem)
    {
        record = null;
        problem = null;

        // A deliberate leniency (docs/operations/standards-conformance.md): the quotes around a TXT
        // string are zone-file presentation syntax, yet clients write them into the value and
        // administrators type them into DNS consoles. Exactly one outer pair is removed; no quote
        // anywhere else is touched, so nothing the checks compare can be shaped by it.
        // Stryker disable once Equality: two quotes alone leave an empty issuer or a quoted one, and neither is an issuer domain name, so the record is for another issuer either way
        if (text.Length >= 2 && text[0] is '"' && text[^1] is '"')
        {
            text = text[1..^1];
        }

        string[] parts = text.Split(';');

        if (!issuerDomainNames.Contains(parts[0].Trim(' ', '\t'), StringComparer.Ordinal))
        {
            return DnsPersistRecordKind.ForAnotherIssuer;
        }

        Dictionary<string, string> parameters = new(StringComparer.OrdinalIgnoreCase);

        for (int index = 1; index < parts.Length; index++)
        {
            string parameter = parts[index].Trim(' ', '\t');

            // RFC 8659 lets the last parameter be followed by a semicolon; an empty one anywhere
            // else is a record that was not written by someone who read the syntax.
            if (parameter.Length is 0 && index == parts.Length - 1)
            {
                continue;
            }

            int equals = parameter.IndexOf('=', StringComparison.Ordinal);
            // Stryker disable once Equality: a parameter that starts with '=' is refused below whichever tag it is given, since neither an empty one nor one starting with '=' matches the tag syntax
            string tag = equals < 0 ? parameter : parameter[..equals].TrimEnd(' ', '\t');
            // Stryker disable once String,Conditional,Equality: a parameter without '=', or with an empty tag, is refused below before its value is read
            string value = equals < 0 ? string.Empty : parameter[(equals + 1)..].TrimStart(' ', '\t');

            // Stryker disable once Equality: a parameter that starts with '=' has an empty tag, which the tag syntax refuses with the same problem
            if (equals < 0 || !TagSyntax().IsMatch(tag) || !ValueSyntax().IsMatch(value))
            {
                problem = $"'{ProblemDetail.Echo(parameter)}' is not a tag=value parameter.";

                return DnsPersistRecordKind.Malformed;
            }

            if (!s_recognisedTags.Contains(tag))
            {
                continue;
            }

            if (!parameters.TryAdd(tag, value))
            {
                problem = $"The parameter '{tag}' appears more than once.";

                return DnsPersistRecordKind.Malformed;
            }
        }

        if (!parameters.TryGetValue(AccountUriTag, out string? accountUri) || accountUri.Length is 0)
        {
            problem = $"The parameter '{AccountUriTag}' is missing.";

            return DnsPersistRecordKind.Malformed;
        }

        DateTime? persistUntil = null;

        if (parameters.TryGetValue(PersistUntilTag, out string? persistUntilText))
        {
            // §4.1 item 5: "the value MUST consist of one or more ASCII digits (0 through 9), with
            // no sign or other characters"; "If the value does not have this form, or exceeds
            // 9223372036854775807 (2^63 - 1), the CA MUST treat the record as malformed". NumberStyles.None
            // takes digits only, and a long holds exactly up to that limit.
            if (!long.TryParse(persistUntilText, NumberStyles.None, CultureInfo.InvariantCulture, out long seconds))
            {
                problem = $"'{ProblemDetail.Echo($"{PersistUntilTag}={persistUntilText}")}' is not a UNIX timestamp in seconds.";

                return DnsPersistRecordKind.Malformed;
            }

            persistUntil = seconds > s_latestUnixSeconds
                ? DateTime.MaxValue
                : DateTimeOffset.FromUnixTimeSeconds(seconds).UtcDateTime;
        }

        bool wildcard = parameters.TryGetValue(PolicyTag, out string? policy)
            && string.Equals(policy, WildcardPolicy, StringComparison.OrdinalIgnoreCase);

        record = new DnsPersistRecord(accountUri, wildcard, persistUntil);

        return DnsPersistRecordKind.Readable;
    }

    [GeneratedRegex("^[A-Za-z0-9][A-Za-z0-9-]*$")]
    private static partial Regex TagSyntax();

    [GeneratedRegex("^[\\x21-\\x7E]*$")]
    private static partial Regex ValueSyntax();
}
