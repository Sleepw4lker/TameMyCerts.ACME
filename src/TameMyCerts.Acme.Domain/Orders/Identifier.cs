using System.Buffers;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace TameMyCerts.Acme.Domain.Orders;

/// <summary>
/// A name an Order asks to have certified, in its canonical spelling: DNS names lowercase, IP
/// addresses as the platform prints them.
/// </summary>
/// <remarks>
/// Canonical because an Authorization is looked up by Identifier for reuse, and a client that
/// spells the same name two ways in two Orders must land on the same Authorization.
/// </remarks>
public sealed record Identifier(IdentifierType Type, string Value)
{
    /// <summary>RFC 1035: a name is at most 253 characters once its labels are joined.</summary>
    private const int MaximumDnsNameLength = 253;

    private const int MaximumLabelLength = 63;

    private const string WildcardPrefix = "*.";
    private const string AceIdnPrefix = "xn--";

    /// <summary>The characters an IPv6 address is written with, an embedded IPv4 address included.</summary>
    private static readonly SearchValues<char> s_addressCharacters = SearchValues.Create("0123456789abcdefABCDEF:.");

    /// <summary>The wire value of <see cref="Type"/>.</summary>
    public string TypeName => Type.ToWireName();

    /// <summary>
    /// The value as a URL host or a <c>host:port</c> pair writes it: an IPv6 address in brackets
    /// (RFC 3986 §3.2.2, RFC 8738 §5), anything else as it is.
    /// </summary>
    public string HostLiteral => Type is IdentifierType.Ip && Value.Contains(':') ? "[" + Value + "]" : Value;

    /// <summary>A DNS name whose leftmost label is <c>*</c>. Only DNS validation can prove control of one.</summary>
    public bool IsWildcard => Type is IdentifierType.Dns && Value.StartsWith(WildcardPrefix, StringComparison.Ordinal);

    /// <summary>
    /// The name a wildcard stands under, which is where its challenge record is published and
    /// what its Authorization names (RFC 8555 §7.1.4); any other Identifier is its own.
    /// </summary>
    public Identifier WithoutWildcard => IsWildcard ? new Identifier(Type, Value[WildcardPrefix.Length..]) : this;

    /// <summary>
    /// The Identifier as one value, <c>type:value</c>: the spelling two sets of Identifiers are
    /// compared by, and the one the audit trail writes. Canonical because <see cref="Value"/> is,
    /// so the same name always reads the same way.
    /// </summary>
    public string Canonical => TypeName + ":" + Value;

    /// <summary>
    /// The Identifier as <see cref="Canonical"/> writes it, so a log message or an assertion shows
    /// it the way operators read it. The record's generated text would print
    /// <see cref="WithoutWildcard"/>, which is this Identifier itself for any name that is not a
    /// wildcard, and recurse until the stack overflows.
    /// </summary>
    public override string ToString() => Canonical;

    /// <summary>
    /// The Identifiers as one value: each <see cref="Canonical"/>, sorted and space-separated, so
    /// that the same set always reads the same way whatever order it arrived in.
    /// </summary>
    public static string Join(IEnumerable<Identifier> identifiers) =>
        string.Join(' ', InJoinOrder(identifiers, identifier => identifier).Select(identifier => identifier.Canonical));

    /// <summary>
    /// The inverse of <see cref="Join"/>: each name, as type and value, in the order it was written.
    /// Compare them with <see cref="JoinedNameComparer"/>.
    /// </summary>
    /// <param name="joined">Identifiers as <see cref="Join"/> wrote them.</param>
    public static string[] SplitJoined(string joined) => joined.Split(' ', StringSplitOptions.RemoveEmptyEntries);

    /// <summary>
    /// How two names that <see cref="SplitJoined"/> returns are compared: ordinally, ignoring case.
    /// </summary>
    /// <remarks>
    /// Every name <see cref="Join"/> writes is <see cref="Canonical"/>, and so lowercase, and for
    /// those ignoring case gives the same answer as an ordinal comparison. Ignoring case is the one
    /// that also leaves a name read back with another case matching itself, as renewal continuity
    /// has always compared the names of the certificates it follows.
    /// </remarks>
    public static StringComparer JoinedNameComparer => StringComparer.OrdinalIgnoreCase;

    /// <summary>
    /// Each label with the positions of its Identifiers in <see cref="Join"/>, counted from 1:
    /// <c>dns-01=1-2 http-01=3-4</c>. Groups are space-separated and sorted ordinally by label;
    /// within one, positions ascend, a run of consecutive positions is written <c>n-m</c>, and runs
    /// are separated by <c>;</c>. Its length depends on the number of Identifiers, not on their
    /// names, and the positions resolve against anything <see cref="Join"/> wrote for the same set.
    /// </summary>
    /// <param name="labelled">Each Identifier with its label, such as the type of the Challenge that proved it.</param>
    public static string JoinPositions(IEnumerable<(Identifier Identifier, string Label)> labelled) =>
        string.Join(
            ' ',
            InJoinOrder(labelled, entry => entry.Identifier)
                .Select((entry, index) => (entry.Label, Position: index + 1))
                .GroupBy(entry => entry.Label, StringComparer.Ordinal)
                .OrderBy(group => group.Key, StringComparer.Ordinal)
                .Select(group => group.Key + "=" + Runs([.. group.Select(entry => entry.Position)])));

    /// <summary>The one order <see cref="Join"/> and <see cref="JoinPositions"/> both write in, so that a position cannot drift from its name.</summary>
    private static IEnumerable<T> InJoinOrder<T>(IEnumerable<T> items, Func<T, Identifier> identifierOf) =>
        items.OrderBy(item => identifierOf(item).Canonical, StringComparer.Ordinal);

    /// <summary>Ascending positions as runs: <c>1-3;5</c>.</summary>
    private static string Runs(int[] ascending)
    {
        List<string> runs = [];
        int start = 0;

        for (int index = 1; index <= ascending.Length; index++)
        {
            if (index == ascending.Length || ascending[index] != ascending[index - 1] + 1)
            {
                string first = ascending[start].ToString(CultureInfo.InvariantCulture);
                runs.Add(start == index - 1 ? first : first + "-" + ascending[index - 1].ToString(CultureInfo.InvariantCulture));
                start = index;
            }
        }

        return string.Join(';', runs);
    }

    /// <summary>
    /// The Identifier set as one fixed-length key: each Identifier as its type and its lowercased
    /// value, de-duplicated and sorted, joined by line feeds, and hashed with SHA-256 (lowercase
    /// hex). The same set always gives the same key whatever order, case or repetition it arrived
    /// in, as Boulder's <c>core.HashIdentifiers</c> does. Every lookup by Identifier set — the
    /// duplicate certificate limit, and the Order reuse that follows it — goes through this one
    /// method, so that two of them can never disagree about whether two sets are the same.
    /// </summary>
    /// <param name="identifiers">The Identifiers of an Order or of a certificate.</param>
    public static string SetHash(IEnumerable<Identifier> identifiers)
    {
        string normalized = string.Join(
            '\n',
            identifiers
                .Select(identifier => identifier.TypeName + ":" + identifier.Value.ToLowerInvariant())
                .Distinct(StringComparer.Ordinal)
                .Order(StringComparer.Ordinal));

        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(normalized)));
    }

    /// <summary>
    /// Whether the two sets of Identifiers name at least one name in common, which is what RFC 9773
    /// §5 asks of an Order and the Predecessor Certificate it replaces.
    /// </summary>
    /// <param name="joined">Identifiers as <see cref="Join"/> wrote them.</param>
    /// <param name="identifiers">The Identifiers to look for.</param>
    public static bool ShareAny(string joined, IEnumerable<Identifier> identifiers)
    {
        string[] names = SplitJoined(joined);

        return identifiers.Any(identifier => names.Contains(identifier.Canonical, JoinedNameComparer));
    }

    /// <summary>The values, sorted and comma-separated, for a problem detail; <paramref name="whenEmpty"/> when there are none.</summary>
    public static string Describe(IEnumerable<Identifier> identifiers, string whenEmpty)
    {
        string[] values = [.. identifiers.Select(identifier => identifier.Value).Order(StringComparer.Ordinal)];

        return values.Length is 0 ? whenEmpty : string.Join(", ", values);
    }

    /// <summary>
    /// Reads an identifier object as a client sent it. An unknown type is refused as
    /// <c>unsupportedIdentifier</c>; a missing or empty value as <c>malformed</c>, since that is no
    /// name at all, as Boulder answers it; a value that cannot be a name of that type as
    /// <c>rejectedIdentifier</c>, with the detail saying what is wrong with it.
    /// </summary>
    public static IdentifierParseResult Parse(string? type, string? value)
    {
        IdentifierType? parsedType = type switch
        {
            "dns" => IdentifierType.Dns,
            "ip" => IdentifierType.Ip,
            _ => null,
        };

        if (parsedType is not IdentifierType identifierType)
        {
            return IdentifierParseResult.Unsupported(
                $"Identifier type '{ProblemDetail.Echo(type ?? string.Empty)}' is not supported; use 'dns' or 'ip'.");
        }

        if (string.IsNullOrEmpty(value))
        {
            return IdentifierParseResult.Malformed("An identifier needs a non-empty value.");
        }

        return identifierType is IdentifierType.Dns ? ParseDns(value) : ParseIp(value);
    }

    private static IdentifierParseResult ParseDns(string value)
    {
        string shown = ProblemDetail.Echo(value);
        char[] lowered = new char[value.Length];

        // Ascii.ToLower folds only A-Z and refuses any non-ASCII character; ToLowerInvariant would turn
        // U+212A KELVIN SIGN into an ASCII k and accept a name the client did not send.
        if (Ascii.ToLower(value, lowered, out int _) is not OperationStatus.Done)
        {
            return IdentifierParseResult.Rejected(
                $"DNS name '{shown}' contains a character that is not ASCII; send internationalized names as A-labels (xn--...).");
        }

        string name = new(lowered);

        if (name.Length > MaximumDnsNameLength)
        {
            return IdentifierParseResult.Rejected(
                $"DNS name '{shown}' is longer than {MaximumDnsNameLength} characters.");
        }

        // Every resolver and URL parser (getaddrinfo, browsers, curl, .NET's Uri and Dns) reads any
        // spelling the platform parses as an address as that address, shorthand IPv4 such as '1234',
        // '10.1' or '0x0a010101' included, and never looks it up. Validation would connect to the
        // address with no name resolved, and no client could reach a host by such a name, so it is
        // refused as ParseIp refuses the shorthand. A wildcard's base name is checked the same way:
        // its Authorization names the base name (RFC 8555 §7.1.4), which would be such an address.
        bool wildcard = name.StartsWith(WildcardPrefix, StringComparison.Ordinal);
        string labels = wildcard ? name[WildcardPrefix.Length..] : name;

        if (IPAddress.TryParse(labels, out IPAddress? address))
        {
            bool spelledAsAddress = address.AddressFamily is AddressFamily.InterNetworkV6
                || string.Equals(address.ToString(), labels, StringComparison.Ordinal);

            return IdentifierParseResult.Rejected((wildcard, spelledAsAddress) switch
            {
                (false, true) => $"'{shown}' is an IP address; send it with type 'ip'.",
                (false, false) => $"'{shown}' reads as the IPv4 address {address} everywhere it is looked up, so it cannot be validated as a DNS name; "
                    + "to order an address, send it with type 'ip' in dotted-decimal form.",
                (true, true) => $"'{shown}' is a wildcard over the IP address {address}; a wildcard needs a DNS name.",
                (true, false) => $"'{shown}' is a wildcard over a name that reads as the IPv4 address {address} everywhere it is looked up; "
                    + "a wildcard needs a DNS name.",
            });
        }

        foreach (string label in labels.Split('.'))
        {
            if (label.Length is 0 || label.Length > MaximumLabelLength)
            {
                return IdentifierParseResult.Rejected(
                    $"DNS name '{shown}' has a label that is empty or longer than {MaximumLabelLength} characters.");
            }

            if (label[0] is '-' || label[^1] is '-')
            {
                return IdentifierParseResult.Rejected($"DNS name '{shown}' has a label that starts or ends with a hyphen.");
            }

            foreach (char character in label)
            {
                if (!char.IsAsciiLetterLower(character) && !char.IsAsciiDigit(character) && character is not '-')
                {
                    return IdentifierParseResult.Rejected(
                        $"DNS name '{shown}' contains a character other than letters, digits, hyphens and dots.");
                }
            }

            if (label.StartsWith(AceIdnPrefix, StringComparison.Ordinal) && !IsPunycode(label))
            {
                return IdentifierParseResult.Rejected(
                    $"DNS name '{shown}' has a label that begins with 'xn--' but is not valid Punycode (RFC 3492); send the A-label your IDN conversion produces.");
            }
        }

        return IdentifierParseResult.Valid(new Identifier(IdentifierType.Dns, name));
    }

    // IdnMapping.GetUnicode refuses a label that does not decode as Punycode (RFC 3492) and one whose
    // decoding would not encode back to the same A-label, so no separate round-trip comparison is needed.
    private static bool IsPunycode(string label)
    {
        try
        {
            _ = new IdnMapping().GetUnicode(label);

            return true;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    private static IdentifierParseResult ParseIp(string value)
    {
        if (!IPAddress.TryParse(value, out IPAddress? address))
        {
            return NotAnIpAddress(value);
        }

        string canonical = address.ToString();

        // The platform reads shorthand IPv4 such as '192.0.2' as an address; a client that sent
        // one did not mean it, so only the four-part dotted form is accepted. IPv6 has several
        // legitimate spellings of one address (RFC 4291 §2.2: case, leading zeros, where '::'
        // stands), none of which can be read as another address, and those are normalised
        // instead, as a DNS name's case is.
        if (address.AddressFamily is AddressFamily.InterNetwork && !string.Equals(canonical, value, StringComparison.Ordinal))
        {
            return IdentifierParseResult.Rejected($"'{value}' is not an IPv4 address in dotted-decimal form.");
        }

        // An IPv6 address is written with hexadecimal digits, colons and dots alone (RFC 4291
        // §2.2). The platform's parser also reads more: the URL host form, in brackets and with
        // an optional port, and a zone index, which names an interface of the host that parsed
        // it. Neither is an address a certificate could carry, and the client that sent one is
        // told so rather than given an Order for the address inside.
        if (value.AsSpan().ContainsAnyExcept(s_addressCharacters))
        {
            return NotAnIpAddress(value);
        }

        // ::ffff:0:0/96 is how a socket API writes an IPv4 host; no host has it on the wire. A
        // certificate naming it carries a 16-byte address no TLS client connecting to the IPv4
        // host compares with, and it would give the same host a second Identifier.
        if (address.IsIPv4MappedToIPv6)
        {
            return IdentifierParseResult.Rejected(
                $"'{ProblemDetail.Echo(value)}' is an IPv4 address written as an IPv4-mapped IPv6 address; "
                + $"order it as '{address.MapToIPv4()}'.");
        }

        return IdentifierParseResult.Valid(new Identifier(IdentifierType.Ip, canonical));
    }

    private static IdentifierParseResult NotAnIpAddress(string value) =>
        IdentifierParseResult.Rejected($"'{ProblemDetail.Echo(value)}' is not an IP address.");
}
