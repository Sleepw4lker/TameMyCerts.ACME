using System.Globalization;
using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain.Orders;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// The issuer domain names this ACME Server advertises for <c>dns-persist-01</c>: the names a
/// DNS administrator writes into a record to say that this server may use it
/// (draft-ietf-acme-dns-persist-03 §4.1), read from
/// <c>Acme:Validation:DnsPersistIssuerDomainNames</c>, or else the host of the base URL.
/// </summary>
/// <remarks>
/// One for the process, read live: the names are the ones the settings hold now, so a reload that
/// passed the gate (ADR 0059) is in force for the next directory request and the next Validation.
/// </remarks>
public sealed class DnsPersistIssuers(IOptionsMonitor<ValidationOptions> options, IServerUrls urls, OfferedChallengeTypes offered)
{
    /// <summary>The most issuer domain names a directory may advertise (draft-ietf-acme-dns-persist-03 §3.2).</summary>
    public const int MaximumNames = 10;

    /// <summary>Whether this deployment offers the challenge: it is the only reason the directory and the challenge object mention issuer domain names.</summary>
    public bool IsOffered => offered.Offers(DnsPersist01ChallengeValidator.ChallengeType);

    /// <summary>
    /// The names in force. Empty only when none can be had — the setting is missing and the base URL's
    /// host is an IP address or not a name a record may carry — which the settings check refuses for a deployment that offers the
    /// challenge, so that no name is advertised that nothing would accept.
    /// </summary>
    public IReadOnlyList<string> Names =>
        TryResolve(options.CurrentValue.DnsPersistIssuerDomainNames, urls.Base, out IReadOnlyList<string> names, out _)
            ? names
            : [];

    /// <summary>
    /// Reads the setting, or, when it is missing, the host of the base URL as a lowercase A-label.
    /// </summary>
    /// <param name="setting">The configured list, or <see langword="null"/> when the key is missing.</param>
    /// <param name="baseUrl">The ACME Server's base URL.</param>
    /// <param name="names">The names, or an empty list when there are none to have.</param>
    /// <param name="failure">Why the setting was refused, or <see langword="null"/> on success.</param>
    /// <returns><see langword="false"/> when the list is empty, an entry is not an issuer domain name, there are too many, or the setting is missing and the base URL's host is an IP address or not an issuer domain name itself.</returns>
    public static bool TryResolve(IReadOnlyList<string>? setting, string baseUrl, out IReadOnlyList<string> names, out string? failure)
    {
        names = [];

        if (setting is null)
        {
            if (!Uri.TryCreate(baseUrl, UriKind.Absolute, out Uri? url) || url.HostNameType is not UriHostNameType.Dns)
            {
                failure = "is required when the base URL's host is an IP address, because there is no name to default to.";

                return false;
            }

            string host = url.IdnHost.ToLowerInvariant();

            if (!IsIssuerDomainName(host))
            {
                failure = $"is required because the base URL's host '{host}' is not a lowercase A-label domain name without a trailing dot, so there is no name to default to.";

                return false;
            }

            names = [host];
            failure = null;

            return true;
        }

        if (setting.Count is 0 or > MaximumNames)
        {
            failure = $"lists {setting.Count.ToString(CultureInfo.InvariantCulture)} names; 1 to {MaximumNames.ToString(CultureInfo.InvariantCulture)} are required, or remove the setting for the host of the base URL.";

            return false;
        }

        foreach (string entry in setting.Where(entry => !IsIssuerDomainName(entry)))
        {
            failure = $"'{entry}' is not a lowercase A-label domain name without a trailing dot.";

            return false;
        }

        names = [.. setting.Distinct(StringComparer.Ordinal)];
        failure = null;

        return true;
    }
    /// <summary>
    /// A name an <see cref="Identifier"/> of type <c>dns</c> could be, by the one set of DNS name
    /// rules <see cref="Identifier.Parse"/> applies (valid Punycode, no dotted quad among them), with
    /// no wildcard, and already in the lowercase spelling that gives it: <see cref="DnsPersistRecord"/>
    /// compares a record's issuer with these names ordinally, so a name is not folded for the
    /// administrator but refused.
    /// </summary>
    private static bool IsIssuerDomainName(string name)
    {
        IdentifierParseResult parsed = Identifier.Parse("dns", name);

        return parsed.IsValid
            && !parsed.Identifier.IsWildcard
            && string.Equals(parsed.Identifier.Value, name, StringComparison.Ordinal);
    }
}
