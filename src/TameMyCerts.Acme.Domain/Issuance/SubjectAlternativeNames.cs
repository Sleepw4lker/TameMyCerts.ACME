using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using TameMyCerts.Acme.Domain.Orders;

namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>
/// Reads the subject alternative names of a CSR or a certificate as Identifiers, the same way for
/// both, so that what is checked before submission and what is verified after issuance is one rule.
/// </summary>
/// <remarks>
/// Only DNS names and IP addresses are names the ACME Server can have proven control of. Any other
/// kind — a user principal name, an e-mail address, a URI — is refused rather than ignored: an
/// Offline Template copies the CSR into the certificate as it is (ADR 0001), and RFC 8555
/// §7.4 forbids issuing a certificate with contents other than those requested. The obsolete
/// subject alternative name extension 2.5.29.7 (szOID_SUBJECT_ALT_NAME) is refused whatever it
/// holds: Windows can still read names from it, the platform does not decode it as subject
/// alternative names, and no ACME client sends one, so its names would otherwise reach the
/// certificate unchecked.
/// </remarks>
public static class SubjectAlternativeNames
{
    // RFC 5280 §4.2.1.6: GeneralName is a CHOICE of context-specific tags; these two are the ones
    // an Identifier can be.
    private static readonly Asn1Tag s_dnsNameTag = new(TagClass.ContextSpecific, 2);
    private static readonly Asn1Tag s_ipAddressTag = new(TagClass.ContextSpecific, 7);

    private const string LegacySubjectAlternativeNameOid = "2.5.29.7";

    /// <summary>
    /// Reads every name in every subject alternative name extension. Returns what is wrong, as a
    /// phrase beginning "subject alternative names", or null when every name is an Identifier.
    /// </summary>
    public static string? TryRead(IEnumerable<X509Extension> extensions, out IReadOnlySet<Identifier> identifiers) =>
        TryRead(extensions, out identifiers, out _);

    /// <summary>
    /// Reads every name in every subject alternative name extension, as <see cref="TryRead(IEnumerable{X509Extension}, out IReadOnlySet{Identifier})"/>
    /// does, and also the names in the order they first appear, each once: a set has no order to report them in.
    /// </summary>
    public static string? TryRead(
        IEnumerable<X509Extension> extensions,
        out IReadOnlySet<Identifier> identifiers,
        out IReadOnlyList<Identifier> inOrder)
    {
        HashSet<Identifier> found = [];
        List<Identifier> ordered = [];
        identifiers = found;
        inOrder = ordered;

        if (extensions.Any(extension => extension.Oid!.Value is LegacySubjectAlternativeNameOid))
        {
            return $"subject alternative names include the obsolete extension {LegacySubjectAlternativeNameOid} (szOID_SUBJECT_ALT_NAME), " +
                "which Windows can read names from but this ACME Server does not: only the extension 2.5.29.17 may carry them";
        }

        foreach (X509SubjectAlternativeNameExtension extension in extensions.OfType<X509SubjectAlternativeNameExtension>())
        {
            if (ReadEntries(extension) is not { } entries)
            {
                return "subject alternative names extension is not valid DER";
            }

            foreach (GeneralName entry in entries)
            {
                if (ReadIdentifier(entry, found, ordered) is string fault)
                {
                    return fault;
                }
            }
        }

        return null;
    }

    /// <summary>
    /// Reads the entries of one subject alternative name extension in the order it holds them, or
    /// returns null when its value is not exactly the DER of GeneralNames. Every reader of subject
    /// alternative names goes through here, so that what counts as readable is one rule.
    /// </summary>
    public static IReadOnlyList<GeneralName>? ReadEntries(X509Extension extension)
    {
        ArgumentNullException.ThrowIfNull(extension);

        try
        {
            // RFC 5280 §4.1: the extension value is exactly the DER of GeneralNames, so bytes after
            // the SEQUENCE make it invalid rather than being ignored.
            AsnReader extensionValue = new(extension.RawData, AsnEncodingRules.DER);
            AsnReader names = extensionValue.ReadSequence();
            extensionValue.ThrowIfNotEmpty();

            List<GeneralName> entries = [];

            while (names.HasData)
            {
                entries.Add(ReadEntry(names));
            }

            return entries;
        }
        // Stryker disable once Block: without the block the method returns its type's default, which is this null
        catch (AsnContentException)
        {
            // The extension's bytes arrive undecoded from a CSR (UnsafeLoadCertificateExtensions) or
            // from a Validation Certificate, so they are the sender's to get wrong. AsnReader reports
            // every malformed encoding this way, so nothing wider is caught.
            return null;
        }
    }

    private static GeneralName ReadEntry(AsnReader names)
    {
        Asn1Tag tag = names.PeekTag();

        if (tag == s_dnsNameTag)
        {
            return new GeneralName(GeneralNameKind.DnsName, names.ReadCharacterString(UniversalTagNumber.IA5String, s_dnsNameTag));
        }

        if (tag == s_ipAddressTag)
        {
            byte[] address = names.ReadOctetString(s_ipAddressTag);

            return new GeneralName(GeneralNameKind.IpAddress, address.Length is 4 or 16 ? new IPAddress(address).ToString() : null);
        }

        names.ReadEncodedValue();

        return new GeneralName(GeneralNameKind.Other, null);
    }

    private static string? ReadIdentifier(GeneralName entry, HashSet<Identifier> found, List<Identifier> ordered)
    {
        if (entry.Kind is GeneralNameKind.Other)
        {
            return "subject alternative names include a name of a kind other than a DNS name or an IP address, " +
                "which this ACME Server cannot certify";
        }

        if (entry.Value is not { } value)
        {
            return "subject alternative names include an IP address that is neither IPv4 nor IPv6";
        }

        IdentifierParseResult parsed = Identifier.Parse(entry.Kind is GeneralNameKind.DnsName ? "dns" : "ip", value);

        if (!parsed.IsValid)
        {
            return $"subject alternative names include '{ProblemDetail.Echo(value)}', which this ACME Server " +
                $"cannot certify: {parsed.Detail.TrimEnd('.')}";
        }

        if (found.Add(parsed.Identifier))
        {
            ordered.Add(parsed.Identifier);
        }

        return null;
    }
}
