using System.Diagnostics.CodeAnalysis;

namespace TameMyCerts.Acme.DirectoryServices.Discovery;

/// <summary>
/// Reads <c>msPKI-RA-Application-Policies</c>, whose syntax depends on the template's schema
/// version: the application policies a Certificate Template demands of a signature, and, on the
/// newer syntax, the key algorithm the template issues for.
/// </summary>
/// <remarks>
/// <para>
/// The attribute is written two ways. On schema version 1 and 2 — and on version 4 that asks for a
/// legacy provider — it is a plain list of object identifiers. On version 3, and version 4 without
/// the legacy provider, it is a property set: grave-accent separated triplets of name, type and
/// value ([MS-CRTD] 2.23.2), in which the property carrying the application policies has the same
/// name as the attribute itself and the property <c>msPKI-Asymmetric-Algorithm</c> carries the key
/// algorithm. The same property set is where a template's private key security descriptor lives,
/// which is why a value cannot simply be read as a list of identifiers and hoped for.
/// </para>
/// <para>
/// Anything that does not parse is reported as unreadable rather than guessed at, and the
/// Certificate Template is skipped and logged (ADR 0115): choosing a Request Agent Certificate or a
/// key against a misread requirement would mean learning about it from the Certification
/// Authority, one failed Order at a time.
/// </para>
/// </remarks>
internal static class ApplicationPoliciesAttribute
{
    /// <summary>The property of the property set that carries the application policies: the attribute's own name.</summary>
    private const string ApplicationPoliciesProperty = "msPKI-RA-Application-Policies";

    /// <summary>The property of the property set that carries the key algorithm.</summary>
    private const string AsymmetricAlgorithmProperty = "msPKI-Asymmetric-Algorithm";

    private const char PropertySeparator = '`';
    private const char PolicySeparator = ',';

    /// <summary>How many segments one property of the property set occupies: name, type, value.</summary>
    private const int SegmentsPerProperty = 3;

    /// <summary>
    /// The object identifiers the attribute demands and the key algorithm it states, or false when
    /// it holds something this parser cannot read.
    /// </summary>
    /// <param name="values">The raw attribute values, as the directory returned them.</param>
    /// <param name="isPropertySet">
    /// Whether the template writes this attribute as a property set, which
    /// <see cref="CertificateTemplateSchema"/> decides from the schema version and the private key
    /// flags.
    /// </param>
    /// <param name="policies">The identifiers demanded, empty when none are.</param>
    /// <param name="asymmetricAlgorithm">
    /// The key algorithm as the property states it, and empty when the attribute states none —
    /// which the plain list syntax never does.
    /// </param>
    public static bool TryRead(
        IReadOnlyList<string> values,
        bool isPropertySet,
        [NotNullWhen(true)] out IReadOnlySet<string>? policies,
        [NotNullWhen(true)] out string? asymmetricAlgorithm)
    {
        HashSet<string> found = new(StringComparer.Ordinal);
        string algorithm = string.Empty;
        policies = null;
        asymmetricAlgorithm = null;

        foreach (string value in values)
        {
            // Stryker disable once Statement,Block : an empty value holds no policies on either syntax
            if (value.Length is 0)
            {
                continue;
            }

            // A plain list is read as it stands; the directory may hold it as one value or several.
            if (!(isPropertySet ? TryReadPropertySet(value, found, ref algorithm) : AddPolicies(value, found)))
            {
                return false;
            }
        }

        policies = found;
        asymmetricAlgorithm = algorithm;

        return true;
    }

    /// <summary>
    /// A property set, from which the application policies and the key algorithm are taken. Every
    /// other property — the key security descriptor, the hash and symmetric algorithms — belongs
    /// to the enrolling client and is none of this ACME Server's business, but the segments still
    /// have to line up for the value to be trusted at all.
    /// </summary>
    private static bool TryReadPropertySet(string value, HashSet<string> found, ref string algorithm)
    {
        string[] segments = value.Split(PropertySeparator);

        // A property set ends with the separator, so the split leaves one empty segment behind it.
        // The value is never empty here, so there is always at least one segment left.
        int length = segments[^1].Length is 0 ? segments.Length - 1 : segments.Length;

        if (length % SegmentsPerProperty is not 0)
        {
            return false;
        }

        for (int index = 0; index < length; index += SegmentsPerProperty)
        {
            if (string.Equals(segments[index], ApplicationPoliciesProperty, StringComparison.OrdinalIgnoreCase))
            {
                if (!AddPolicies(segments[index + 2], found))
                {
                    return false;
                }
            }
            else if (string.Equals(segments[index], AsymmetricAlgorithmProperty, StringComparison.OrdinalIgnoreCase))
            {
                algorithm = segments[index + 2].Trim();
            }
        }

        return true;
    }

    /// <summary>
    /// Every identifier in a comma-separated list, refusing the whole list if any of them is not an
    /// object identifier.
    /// </summary>
    private static bool AddPolicies(string list, HashSet<string> found)
    {
        foreach (string policy in list.Split(PolicySeparator))
        {
            string trimmed = policy.Trim();

            if (trimmed.Length is 0)
            {
                continue;
            }

            if (!IsObjectIdentifier(trimmed))
            {
                return false;
            }

            found.Add(trimmed);
        }

        return true;
    }

    /// <summary>
    /// Whether this is an object identifier in dotted form: what both syntaxes hold, and what an
    /// SDDL string or a provider name is not. Also what a template's <c>msPKI-Cert-Template-OID</c>
    /// and each value of its <c>pKIExtendedKeyUsage</c> must be.
    /// </summary>
    internal static bool IsObjectIdentifier(string value)
    {
        string[] arcs = value.Split('.');

        if (arcs.Length < 2)
        {
            return false;
        }

        foreach (string arc in arcs)
        {
            if (arc.Length is 0 || !arc.All(char.IsAsciiDigit))
            {
                return false;
            }
        }

        return true;
    }
}
