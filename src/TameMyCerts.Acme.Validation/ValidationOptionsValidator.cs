using System.Buffers;
using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain;

namespace TameMyCerts.Acme.Validation;

/// <summary>Refuses at startup a Validation configuration that could not run.</summary>
public sealed class ValidationOptionsValidator : IValidateOptions<ValidationOptions>
{
    private static readonly SearchValues<char> s_accountHashPrefixCharacters = SearchValues.Create(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~%:/?#[]@!$&'()*+,=");

    private readonly IReadOnlyCollection<string> _implemented;
    private readonly IServerUrls _urls;

    /// <summary>Judges the settings against the challenge types this build implements.</summary>
    /// <param name="implemented">Every challenge type registered in the build, one per validator.</param>
    /// <param name="urls">The addresses of this ACME Server, whose base URL the issuer domain names default from.</param>
    public ValidationOptionsValidator(IEnumerable<ImplementedChallengeType> implemented, IServerUrls urls)
    {
        ArgumentNullException.ThrowIfNull(implemented);
        ArgumentNullException.ThrowIfNull(urls);

        _implemented = [.. implemented.Select(type => type.Name)];
        _urls = urls;
    }

    /// <inheritdoc/>
    public ValidateOptionsResult Validate(string? name, ValidationOptions options)
    {
        List<string> failures = [];

        if (!ValidationOptions.TryParseRetryDelays(options.RetryDelays, out _, out string? failure))
        {
            failures.Add($"{ValidationOptions.SectionName}:{nameof(ValidationOptions.RetryDelays)}: {failure}");
        }

        if (options.MaximumConcurrentAttempts < 1)
        {
            failures.Add(
                $"{ValidationOptions.SectionName}:{nameof(ValidationOptions.MaximumConcurrentAttempts)} must be at least 1.");
        }

        if (options.MaximumConcurrentAttemptsPerAccount < 1)
        {
            failures.Add(
                $"{ValidationOptions.SectionName}:{nameof(ValidationOptions.MaximumConcurrentAttemptsPerAccount)} must be at least 1.");
        }

        if (options.MaximumRetryAfter < TimeSpan.FromSeconds(1))
        {
            failures.Add(
                $"{ValidationOptions.SectionName}:{nameof(ValidationOptions.MaximumRetryAfter)} must be at least 1 second.");
        }

        AddRangeFailures(failures, nameof(ValidationOptions.DeniedConnectionTargets), options.DeniedConnectionTargets, permits: false);
        AddRangeFailures(failures, nameof(ValidationOptions.PermittedConnectionTargets), options.PermittedConnectionTargets, permits: true);
        AddRangeFailures(failures, nameof(ValidationOptions.DeniedQueryTargets), options.DeniedQueryTargets, permits: false);
        AddRangeFailures(failures, nameof(ValidationOptions.PermittedQueryTargets), options.PermittedQueryTargets, permits: true);

        if (!ValidationOptions.TryParseChallengeTypes(options.OfferedChallengeTypes, _implemented, out IReadOnlySet<string> offered, out failure))
        {
            failures.Add($"{ValidationOptions.SectionName}:{nameof(ValidationOptions.OfferedChallengeTypes)}: {failure}");
        }

        // The names are checked whether or not the challenge is offered, so that a value that
        // would be refused later is refused when it is written; only the default needs the offer.
        bool required = offered.Contains(DnsPersist01ChallengeValidator.ChallengeType)
            || options.DnsPersistIssuerDomainNames is not null;

        if (required && !DnsPersistIssuers.TryResolve(options.DnsPersistIssuerDomainNames, _urls.Base, out _, out failure))
        {
            failures.Add($"{ValidationOptions.SectionName}:{nameof(ValidationOptions.DnsPersistIssuerDomainNames)} {failure}");
        }

        // The prefix is advertised only while the challenge is offered. Draft -03 section 4.1 item
        // 3: "The CA MUST choose a prefix such that ... appending the remaining components yields
        // both a valid URI ([RFC3986]) and a value conforming to the value production of the
        // issue-value grammar in [RFC8659]", and a client that finds otherwise treats dns-persist-01
        // as unavailable. The prefix is built on the base URL, which keeps a Unicode host as written.
        if (offered.Contains(DnsPersist01ChallengeValidator.ChallengeType) && !IsAccountHashPrefix(_urls.AccountHashPrefix))
        {
            failures.Add(
                $"Acme:BaseUrl gives the dns-persist-01 account hash prefix '{_urls.AccountHashPrefix}', which a client must refuse: " +
                "it may hold only ASCII letters, digits and the characters - . _ ~ % : / ? # [ ] @ ! $ & ' ( ) * + , = " +
                "(draft-ietf-acme-dns-persist-03 section 4.1). Write an internationalized host name in its A-label form (xn--) " +
                "and leave semicolons out of the path.");
        }

        return failures.Count is 0
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(failures);
    }

    /// <summary>
    /// Whether every character is both in the reserved or unreserved sets of RFC 3986 (or <c>%</c>)
    /// and in the value production of RFC 8659 §4.2, which takes every visible ASCII character but
    /// the semicolon: what a draft -03 client checks before it builds a record.
    /// </summary>
    private static bool IsAccountHashPrefix(string prefix) => !prefix.AsSpan().ContainsAnyExcept(s_accountHashPrefixCharacters);

    /// <summary>
    /// Adds why a list of ranges cannot be read. An empty allow list would permit no address at all,
    /// which nobody means; missing is how a deployment says it has no allow list.
    /// </summary>
    private static void AddRangeFailures(List<string> failures, string setting, string[]? ranges, bool permits)
    {
        string? failure = permits && ranges is []
            ? "permits no address; remove the setting for no restriction."
            : NetworkRangeList.TryParse(ranges ?? [], out _, out string? unreadable) ? null : unreadable;

        if (failure is not null)
        {
            failures.Add($"{ValidationOptions.SectionName}:{setting}: {failure}");
        }
    }
}
