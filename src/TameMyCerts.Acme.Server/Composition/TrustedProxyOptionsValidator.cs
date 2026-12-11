using System.Net;
using System.Net.NetworkInformation;
using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Validation;

namespace TameMyCerts.Acme.Server.Composition;

/// <summary>
/// Refuses a Trusted Proxy that is not an address or a range one network wide, or that covers this
/// host, loopback or one of its own interface addresses: at startup, and on a reload, which is then
/// rejected with the previous list kept in force (ADR 0059).
/// </summary>
/// <remarks>
/// A proxy on the ACME Host connects from the host's own addresses, which makes every remote caller
/// it forwards a caller on this host (ADR 0070). The host's addresses are read when the list is
/// judged, so a list that was valid stays in force when an address is added to the host later.
/// </remarks>
/// <param name="ownHost">The host's own addresses, as Readiness and Validation read them.</param>
public sealed class TrustedProxyOptionsValidator(OwnHostAddresses ownHost) : IValidateOptions<TrustedProxyOptions>
{
    /// <inheritdoc/>
    public ValidateOptionsResult Validate(string? name, TrustedProxyOptions options)
    {
        string[] entries = options.TrustedProxies ?? [];

        if (!TrustedProxyList.TryParse(entries, out IReadOnlyList<IPNetwork> proxies, out string? failure))
        {
            return ValidateOptionsResult.Fail($"{TrustedProxyOptions.Setting}: {failure}");
        }

        string[] failures;

        try
        {
            failures =
            [
                .. entries.Zip(proxies)
                    .Select(pair => (Entry: pair.First, Own: ownHost.OwnAddressIn(pair.Second)))
                    .Where(pair => pair.Own is not null)
                    .Select(pair => $"{TrustedProxyOptions.Setting}: '{pair.Entry}' covers {pair.Own}, an address of this host, and {TrustedProxyList.OwnHostRefusal}"),
            ];
        }
        catch (NetworkInformationException exception)
        {
            // Refused rather than thrown: a start that cannot judge the list is refused by name,
            // and a reload is rejected with the previous list in force instead of failing on the
            // file watcher's thread.
            return ValidateOptionsResult.Fail(
                $"{TrustedProxyOptions.Setting}: the addresses of this host could not be read, so no entry can be checked " +
                $"against them ({exception.Message}).");
        }

        return failures.Length is 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
    }
}
