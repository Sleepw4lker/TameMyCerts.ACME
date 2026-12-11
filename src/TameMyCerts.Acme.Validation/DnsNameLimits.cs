using System.Text;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// Whether a name read from a Validation Target's answer may be handed on to a DNS lookup: checked
/// here, before the lookup, because the libraries below refuse such a name by throwing an exception
/// that says nothing about DNS, which would end the attempt as a server error rather than as the
/// Validation Target's fault.
/// </summary>
/// <remarks>
/// <para>
/// A CNAME target or a name server's name in an answer, or the host of an http-01 redirect, is
/// whatever the zone or the web server of whoever ordered the certificate says it is. The limits are
/// RFC 1035 §2.3.4's: a label of one to 63 octets, a name of at most 255 octets as it is written into
/// a query, its root label included. One trailing dot is the root and is allowed.
/// </para>
/// <para>
/// A name asked through a DNS query is also held to letters, digits, hyphens and underscores, the
/// characters of a host name (RFC 1123 §2.1) and of the underscore-prefixed names the DNS challenges
/// use (RFC 8552). DnsClient.NET's reader writes any other octet of a name in an answer as an escape,
/// <c>\255</c> or <c>\.</c>, and neither DnsClient.NET nor <see cref="AuthoritativeDnsMessage"/> reads
/// the escape back: either would ask for a different name than the one in the answer, or refuse it
/// as not a host name.
/// </para>
/// </remarks>
internal static class DnsNameLimits
{
    /// <summary>RFC 1035 §2.3.4: a label is at most 63 octets.</summary>
    public const int MaximumLabelLength = 63;

    /// <summary>RFC 1035 §2.3.4: a name is at most 255 octets, each label's length octet and the root's included.</summary>
    public const int MaximumNameLength = 255;

    /// <summary>The labels of a name, its one trailing dot (the root) left off.</summary>
    /// <param name="name">The name, with or without the trailing dot.</param>
    public static string[] LabelsOf(string name) =>
        (name.EndsWith('.') ? name[..^1] : name).Split('.');

    /// <summary>
    /// What makes a name too long for DNS, worded to follow "the name is not one DNS can resolve:",
    /// or <see langword="null"/> when it fits. The detail never repeats the name.
    /// </summary>
    /// <param name="name">The name, with or without the trailing dot.</param>
    public static string? LengthFaultOf(string name)
    {
        int length = 1;

        foreach (string label in LabelsOf(name))
        {
            int octets = Encoding.UTF8.GetByteCount(label);

            if (octets is 0 or > MaximumLabelLength)
            {
                return $"a label is empty or longer than {MaximumLabelLength} octets";
            }

            length += 1 + octets;
        }

        return length > MaximumNameLength ? $"it is longer than {MaximumNameLength} octets" : null;
    }

    /// <summary>Throws unless a DNS query can ask for the name, as <see cref="DnsNameLimits"/> describes.</summary>
    /// <param name="name">The name, with or without the trailing dot.</param>
    /// <exception cref="DnsQueryException">The name is not one a DNS query can ask for.</exception>
    public static void ThrowIfNotQueryable(string name)
    {
        string? fault = LengthFaultOf(name)
            ?? (LabelsOf(name).All(label => label.All(IsHostNameCharacter))
                ? null
                : "a label holds a character other than a letter, a digit, a hyphen or an underscore");

        if (fault is not null)
        {
            throw new DnsQueryException(DnsQueryFailure.NotQueryable, $"{name} is not a name a DNS query can ask for: {fault}.");
        }
    }

    private static bool IsHostNameCharacter(char character) => char.IsAsciiLetterOrDigit(character) || character is '-' or '_';
}
