using System.Formats.Asn1;

namespace TameMyCerts.Acme.Tests;

/// <summary>
/// Structural changes to the extensions of a TBSCertificate, which byte-level mutation seldom
/// makes and a certificate parser must still survive: an extension removed, repeated next to itself
/// or at the end, its critical flag flipped or spelled out as FALSE, its value emptied, padded or
/// wrapped once more, and the whole list dropped or reversed; and, for the values a test cares
/// about, an extension replaced or added with a value the test supplies. Every edit is written
/// with the DER writer, so it is the edit and nothing else that changes. Not random; the seed is 0.
/// </summary>
/// <remarks>
/// Each edit reads the TBSCertificate it is applied to, so it is applied to the one it was made
/// for: wrap it in <see cref="ResignedCertificate.Of"/>, which applies it to that TBSCertificate.
/// </remarks>
public static class CertificateExtensionEdits
{
    private static readonly Asn1Tag s_extensionsTag = new(TagClass.ContextSpecific, 3, isConstructed: true);

    /// <summary>Every structural edit of every extension of the TBSCertificate, and of the list as a whole.</summary>
    public static IEnumerable<Mutation> Structural(byte[] tbs)
    {
        Read(tbs, out _, out List<Extension> extensions);
        int iteration = 0;

        for (int index = 0; index < extensions.Count; index++)
        {
            int target = index;
            string oid = extensions[index].Oid;

            (string Kind, Action<List<Extension>> Change)[] edits =
            [
                ("removed", list => list.RemoveAt(target)),
                ("repeated next to itself", list => list.Insert(target + 1, list[target])),
                ("repeated at the end", list => list.Add(list[target])),
                ("critical flag flipped", list => list[target] = list[target] with { Critical = list[target].Critical is true ? null : true }),
                ("critical spelled out as FALSE", list => list[target] = list[target] with { Critical = false }),
                ("value emptied", list => list[target] = list[target] with { Value = [] }),
                ("value followed by a zero octet", list => list[target] = list[target] with { Value = [.. list[target].Value, 0x00] }),
                ("value wrapped in an OCTET STRING", list => list[target] = list[target] with { Value = OctetString(list[target].Value) }),
                ("value repeated", list => list[target] = list[target] with { Value = [.. list[target].Value, .. list[target].Value] }),
            ];

            foreach ((string kind, Action<List<Extension>> change) in edits)
            {
                yield return Edit(iteration++, $"extension {target} ({oid}) {kind}", change);
            }
        }

        yield return Edit(iteration++, "every extension removed", list => list.Clear());
        yield return Edit(iteration, "extensions in reverse order", list => list.Reverse());
    }

    /// <summary>
    /// For each value given, the extension <paramref name="oid"/> with that value instead of its own,
    /// and the same value added as a second instance after the original; critical when
    /// <paramref name="critical"/> is true, as the original otherwise.
    /// </summary>
    public static IEnumerable<Mutation> Values(string oid, IEnumerable<(string Kind, byte[] Value)> values, bool? critical = null)
    {
        int iteration = 0;

        foreach ((string kind, byte[] value) in values)
        {
            yield return Edit(iteration++, $"extension {oid} replaced by {kind}", list =>
            {
                int index = list.FindIndex(extension => extension.Oid == oid);

                if (index < 0)
                {
                    list.Add(new Extension(oid, critical, value));
                }
                else
                {
                    list[index] = list[index] with { Value = value, Critical = critical ?? list[index].Critical };
                }
            });

            yield return Edit(iteration++, $"extension {oid} followed by a second one holding {kind}", list =>
            {
                int index = list.FindIndex(extension => extension.Oid == oid);
                list.Insert(index + 1, new Extension(oid, critical ?? (index < 0 ? null : list[index].Critical), value));
            });
        }
    }

    private static Mutation Edit(int iteration, string kind, Action<List<Extension>> change) =>
        new(0, iteration, kind, bytes =>
        {
            if (!Read(bytes, out List<byte[]> fields, out List<Extension> extensions))
            {
                return bytes;
            }

            change(extensions);

            return Write(fields, extensions);
        });

    /// <summary>Splits a TBSCertificate into its fields before the extensions and its extensions; false when it does not read as one.</summary>
    private static bool Read(byte[] tbs, out List<byte[]> fields, out List<Extension> extensions)
    {
        fields = [];
        extensions = [];

        try
        {
            AsnReader certificate = new AsnReader(tbs, AsnEncodingRules.DER).ReadSequence();

            while (certificate.HasData)
            {
                if (certificate.PeekTag() != s_extensionsTag)
                {
                    fields.Add(certificate.ReadEncodedValue().ToArray());
                    continue;
                }

                AsnReader list = certificate.ReadSequence(s_extensionsTag).ReadSequence();

                while (list.HasData)
                {
                    AsnReader extension = list.ReadSequence();
                    string oid = extension.ReadObjectIdentifier();
                    bool? critical = extension.PeekTag() == Asn1Tag.Boolean ? extension.ReadBoolean() : null;
                    extensions.Add(new Extension(oid, critical, extension.ReadOctetString()));
                }
            }

            return true;
        }
        catch (AsnContentException)
        {
            return false;
        }
    }

    private static byte[] Write(List<byte[]> fields, List<Extension> extensions)
    {
        AsnWriter writer = new(AsnEncodingRules.DER);

        using (writer.PushSequence())
        {
            foreach (byte[] field in fields)
            {
                writer.WriteEncodedValue(field);
            }

            // RFC 5280 §4.1 gives the list at least one extension; none is no list at all.
            if (extensions.Count is not 0)
            {
                using (writer.PushSequence(s_extensionsTag))
                using (writer.PushSequence())
                {
                    foreach (Extension extension in extensions)
                    {
                        using (writer.PushSequence())
                        {
                            writer.WriteObjectIdentifier(extension.Oid);

                            if (extension.Critical is bool critical)
                            {
                                writer.WriteBoolean(critical);
                            }

                            writer.WriteOctetString(extension.Value);
                        }
                    }
                }
            }
        }

        return writer.Encode();
    }

    private static byte[] OctetString(byte[] value)
    {
        AsnWriter writer = new(AsnEncodingRules.DER);
        writer.WriteOctetString(value);

        return writer.Encode();
    }

    /// <summary>One extension: its OID, its critical flag as written (null when absent) and its value.</summary>
    private sealed record Extension(string Oid, bool? Critical, byte[] Value);
}
