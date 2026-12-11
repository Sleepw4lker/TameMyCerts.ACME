using System.Net;
using System.Net.Sockets;

namespace TameMyCerts.Acme.Domain;

/// <summary>
/// Reads a configured list of CIDR ranges: the Validation engine's outbound lists, the Readiness
/// Endpoint's permitted callers and the Trusted Proxies read the same way, '10.1/16' refused alike.
/// </summary>
/// <remarks>
/// What a list may hold beyond being readable is its reader's call: the Trusted Proxies also take
/// a single address and refuse a range wider than one network (<see cref="TrustedProxyList"/>).
/// </remarks>
public static class NetworkRangeList
{
    /// <summary>
    /// Reads the ranges of <paramref name="setting"/> for a consumer, which never sees a value the
    /// validator refused: the start refuses it, and a reload that fails validation keeps the
    /// previous values (ADR 0059). If one arrived anyway, throwing beats guessing at a boundary.
    /// </summary>
    /// <param name="ranges">The configured list; a missing one is passed as an empty one.</param>
    /// <param name="setting">The setting it came from, named in the exception.</param>
    /// <exception cref="InvalidOperationException">An entry is not a CIDR range.</exception>
    public static IReadOnlyList<IPNetwork> Parse(IReadOnlyList<string> ranges, string setting) =>
        TryParse(ranges, out IReadOnlyList<IPNetwork> networks, out string? failure)
            ? networks
            : throw new InvalidOperationException($"{setting}: {failure}");

    /// <summary>
    /// Reads a list of CIDR ranges, or says which entry cannot be one. An empty list is how a deny
    /// list says "no rule of my own"; whether an allow list may be empty is its reader's call.
    /// </summary>
    /// <param name="ranges">The configured list; a missing one is passed as an empty one.</param>
    /// <param name="networks">The ranges, as the ACME Server understands them.</param>
    /// <param name="failure">Why an entry was refused, or <see langword="null"/> on success.</param>
    public static bool TryParse(IReadOnlyList<string> ranges, out IReadOnlyList<IPNetwork> networks, out string? failure)
    {
        networks = [];
        failure = null;
        List<IPNetwork> parsed = [];

        // A JSON null in the array arrives as a null entry, whatever the element type says; it is
        // refused as the empty entry it is.
        foreach (string entry in ranges.Select(entry => entry ?? string.Empty))
        {
            if (ShorthandExpansionOf(entry) is string expansion)
            {
                failure = $"'{entry}' is not a CIDR range; write the network address in full, as '{expansion}'.";

                return false;
            }

            if (NonDecimalReadingOf(entry) is string reading)
            {
                failure = $"'{entry}' is ambiguous: a part with a leading zero is read as octal or hexadecimal, "
                    + $"which makes it '{reading}'; write each part of the address in decimal without leading zeros.";

                return false;
            }

            // Host bits set are accepted and normalized away — '10.1.2.3/24' unambiguously means
            // the range holding that host, as every firewall reads it. The effective ranges are
            // logged at startup so that the normalization is visible rather than silent.
            if (!IPNetwork.TryParse(entry, out IPNetwork network))
            {
                failure = $"'{entry}' is not a CIDR range, such as '10.0.0.0/8' or 'fc00::/7'.";

                return false;
            }

            // An address is judged in its IPv4 form whichever way it arrived, so a range written in
            // the IPv4-mapped IPv6 form would cover nothing at all — silently. A prefix that keeps
            // the mapped form's ::ffff: is at least 96 bits long, so the IPv4 prefix is never negative.
            if (network.BaseAddress.IsIPv4MappedToIPv6)
            {
                failure = $"'{entry}' is an IPv4 range written in its IPv4-mapped IPv6 form, and an address is "
                    + "always judged in its IPv4 form; write it as "
                    + $"'{new IPNetwork(network.BaseAddress.MapToIPv4(), network.PrefixLength - 96)}'.";

                return false;
            }

            parsed.Add(network);
        }

        networks = parsed;

        return true;
    }

    /// <summary>
    /// What an entry in classful shorthand was meant to say, or <see langword="null"/> when it is
    /// not shorthand. <c>IPAddress.Parse</c> reads '10.1/16' as 10.0.0.1, so the range becomes
    /// 10.0.0.0/16 rather than the 10.1.0.0/16 that was meant — silently, and with the wrong hosts
    /// on either side of the boundary. Refused rather than guessed at.
    /// </summary>
    private static string? ShorthandExpansionOf(string entry)
    {
        if (IPv4PartOf(entry) is not var (written, _, prefix))
        {
            return null;
        }

        string[] octets = written.Split('.');

        return octets.Length < 4
            ? string.Join('.', octets.Concat(Enumerable.Repeat("0", 4 - octets.Length))) + prefix
            : null;
    }

    /// <summary>
    /// What a four-part entry not written in plain decimal is read as, or <see langword="null"/>
    /// when it is written in plain decimal. <c>IPAddress.Parse</c> reads a part with a leading
    /// zero as octal and one with <c>0x</c> as hexadecimal, so '010.0.0.0/8' becomes 8.0.0.0/8
    /// where most readers would see 10.0.0.0/8. Refused rather than guessed at, in either reading.
    /// </summary>
    private static string? NonDecimalReadingOf(string entry) =>
        IPv4PartOf(entry) is var (written, read, prefix) && !ReadsAsWritten(read, written)
            ? $"{read}{prefix}"
            : null;

    /// <summary>
    /// Whether an address the platform reads as IPv4 is written as it writes it back: four parts in
    /// plain decimal. The shorthand '10.1' (10.0.0.1), the octal '010.0.0.1' (8.0.0.1) and the
    /// hexadecimal '0x7f.1' (127.0.0.1) are not, by the same rules that refuse them in a range. Any
    /// other text is left to its reader to judge.
    /// </summary>
    /// <param name="address">The address as written, with no prefix and no port.</param>
    public static bool IsWrittenInFull(string address) =>
        !IPAddress.TryParse(address, out IPAddress? read)
        || read.AddressFamily is not AddressFamily.InterNetwork
        || ReadsAsWritten(read, address);

    private static bool ReadsAsWritten(IPAddress read, string written) =>
        string.Equals(read.ToString(), written, StringComparison.Ordinal);

    /// <summary>
    /// The address of an entry as written and as the platform reads it, with the slash and prefix
    /// that follow it, or <see langword="null"/> when the entry has no slash or its address is not
    /// one the platform reads as IPv4.
    /// </summary>
    private static (string Written, IPAddress Read, string Prefix)? IPv4PartOf(string entry)
    {
        int slash = entry.IndexOf('/', StringComparison.Ordinal);

        // Stryker disable once Equality: an entry that starts with '/' has an empty address, which IPAddress.TryParse refuses, so it has no IPv4 part either way
        if (slash < 0)
        {
            return null;
        }

        string written = entry[..slash];

        return IPAddress.TryParse(written, out IPAddress? read) && read.AddressFamily is AddressFamily.InterNetwork
            ? (written, read, entry[slash..])
            : null;
    }
}
