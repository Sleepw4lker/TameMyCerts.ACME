using System.Net;
using System.Net.Sockets;

namespace TameMyCerts.Acme.Domain;

/// <summary>
/// Reads the Trusted Proxies: the addresses whose <c>X-Forwarded-For</c> the ACME Server believes.
/// An entry is a single address or a CIDR range, read as every range list is read
/// (<see cref="NetworkRangeList"/>), and a range is at most one network wide.
/// </summary>
/// <remarks>
/// Every address on the list may say which client it forwards for, and so choose the Client
/// Address that rate limits count and Audit Events record. A reverse proxy is a host, or a few
/// behind one address range, so anything wider than a /24 (IPv4) or a /64 (IPv6) is refused, a
/// catch-all with it. An IPv4-mapped IPv6 entry is judged as the IPv4 it wraps: the shared reader
/// refuses that form outright and names the IPv4 entry to write instead, so a <c>::ffff:0:0/96</c>,
/// which is every IPv4 address, never passes as a narrow IPv6 range. A loopback entry is refused
/// too: a proxy on the ACME Host itself is unsupported. The host's own interface addresses are not
/// known here; the setting's validator refuses an entry that covers one.
/// </remarks>
public static class TrustedProxyList
{
    /// <summary>The shortest IPv4 prefix a Trusted Proxy range may have.</summary>
    public const int WidestIPv4PrefixLength = 24;

    /// <summary>The shortest IPv6 prefix a Trusted Proxy range may have.</summary>
    public const int WidestIPv6PrefixLength = 64;

    /// <summary>
    /// Reads the Trusted Proxies of <paramref name="setting"/> for a consumer, which never sees a
    /// value the validator refused (ADR 0059). If one arrived anyway, throwing beats trusting it.
    /// </summary>
    /// <param name="entries">The configured list; a missing one is passed as an empty one.</param>
    /// <param name="setting">The setting it came from, named in the exception.</param>
    /// <exception cref="InvalidOperationException">An entry is not an address or a range one network wide.</exception>
    public static IReadOnlyList<IPNetwork> Parse(IReadOnlyList<string> entries, string setting) =>
        TryParse(entries, out IReadOnlyList<IPNetwork> proxies, out string? failure)
            ? proxies
            : throw new InvalidOperationException($"{setting}: {failure}");

    /// <summary>
    /// Reads the Trusted Proxies, or says which entry cannot be one. An empty list trusts no proxy,
    /// which is the default: every request is attributed to its connection's own address.
    /// </summary>
    /// <param name="entries">The configured list; a missing one is passed as an empty one.</param>
    /// <param name="proxies">The ranges the Trusted Proxies send from, a single address as a range of its own.</param>
    /// <param name="failure">Why an entry was refused, or <see langword="null"/> on success.</param>
    public static bool TryParse(IReadOnlyList<string> entries, out IReadOnlyList<IPNetwork> proxies, out string? failure)
    {
        proxies = [];
        string[] written = [.. entries.Select(entry => entry ?? string.Empty)];

        if (!NetworkRangeList.TryParse([.. written.Select(AsRange)], out IReadOnlyList<IPNetwork> networks, out failure))
        {
            return false;
        }

        failure = written.Zip(networks, FailureOf).FirstOrDefault(refusal => refusal is not null);

        if (failure is not null)
        {
            return false;
        }

        proxies = networks;

        return true;
    }

    /// <summary>A single address as the range that holds it alone; anything else as written, for the shared reader to judge.</summary>
    private static string AsRange(string entry) =>
        !entry.Contains('/', StringComparison.Ordinal) && IPAddress.TryParse(entry, out IPAddress? address)
            ? entry + (address.AddressFamily is AddressFamily.InterNetwork ? "/32" : "/128")
            : entry;

    /// <summary>
    /// Why a reverse proxy on the ACME Host itself is refused, which a loopback entry, and an
    /// entry that covers one of the host's own addresses, would trust.
    /// </summary>
    public const string OwnHostRefusal =
        "a proxy on the ACME Host itself is not supported: it would make every remote caller a caller on this host. "
        + "Run the proxy on a host of its own (User Guide, Preparing the environment, Behind a reverse proxy).";

    private static string? FailureOf(string entry, IPNetwork network)
    {
        if (network.PrefixLength is 0)
        {
            return $"'{entry}' covers every address, so any sender could say which client it forwards for; list the addresses of the reverse proxies.";
        }

        int widest = network.BaseAddress.AddressFamily is AddressFamily.InterNetwork ? WidestIPv4PrefixLength : WidestIPv6PrefixLength;

        if (network.PrefixLength < widest)
        {
            return $"'{entry}' is wider than a /{widest}, and every address in it may say which client it forwards for; "
                + $"list the addresses of the reverse proxies, or a range of at most a /{widest}.";
        }

        // A range no wider than a /24 lies wholly inside 127.0.0.0/8 or wholly outside it, so its
        // base address decides; an IPv6 range is loopback when it holds ::1.
        return IPAddress.IsLoopback(network.BaseAddress) || network.Contains(IPAddress.IPv6Loopback)
            ? $"'{entry}' covers a loopback address, and {OwnHostRefusal}"
            : null;
    }
}
