using System.Formats.Asn1;
using System.Security.Cryptography.X509Certificates;

namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>
/// Reads the object identifiers an extension lists as a SEQUENCE OF, the shape of the extended key
/// usage and the certificate policies extensions alike.
/// </summary>
internal static class ExtensionOids
{
    /// <summary>
    /// The identifiers of every extension with this OID among these, or null when one of them
    /// cannot be read. With no such extension there are none.
    /// </summary>
    /// <param name="extensions">The extensions, as the platform loaded them.</param>
    /// <param name="oid">The extension's OID, in dotted form.</param>
    /// <param name="element">Reads one element of the sequence and returns its identifier in dotted form.</param>
    /// <returns>The identifiers in dotted form; empty when there are none; null when an extension is not valid DER.</returns>
    internal static HashSet<string>? ReadSequenceOf(
        IEnumerable<X509Extension> extensions,
        string oid,
        Func<AsnReader, string> element)
    {
        HashSet<string> identifiers = new(StringComparer.Ordinal);

        foreach (X509Extension extension in extensions)
        {
            if (!string.Equals(extension.Oid!.Value, oid, StringComparison.Ordinal))
            {
                continue;
            }

            try
            {
                AsnReader extensionValue = new(extension.RawData, AsnEncodingRules.DER);
                AsnReader elements = extensionValue.ReadSequence();
                extensionValue.ThrowIfNotEmpty();

                while (elements.HasData)
                {
                    identifiers.Add(element(elements));
                }
            }
            catch (AsnContentException)
            {
                // AsnReader reports every malformed encoding this way, so nothing wider is caught.
                return null;
            }
        }

        return identifiers;
    }
}
