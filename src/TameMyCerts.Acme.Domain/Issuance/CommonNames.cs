using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TameMyCerts.Acme.Domain.Orders;

namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>
/// The rule a subject's common name is held to, one rule for the CSR before it is submitted and for
/// the certificate the Certification Authority issued (ADR 0014): it repeats one of the names, or it
/// is left out.
/// </summary>
/// <remarks>
/// A common name is untyped, so it is one of the names if it reads as a DNS name or an IP address
/// among them: a DNS name compared without regard to case, an IP address in its canonical text form,
/// and a wildcard only as the identical wildcard. One of zero length counts as none (see
/// <see cref="CertificateSigningRequest"/>). Everything else fails closed, since what the common
/// name says could not be told: a value that is not a string, a subject or value that cannot be
/// decoded, a component of several attributes, which the platform reads none of, and more than one
/// common name, which no client sends and no relying party reads the same way.
/// </remarks>
internal static class CommonNames
{
    private const string CommonNameOid = "2.5.4.3";

    /// <summary>
    /// Checks the subject's common names against the names; what is wrong, or
    /// <see cref="CommonNameFault.None"/>.
    /// </summary>
    /// <param name="subject">The subject of the CSR or of the issued certificate.</param>
    /// <param name="names">The names the common name may repeat.</param>
    /// <param name="commonName">The common name that is none of the names, for <see cref="CommonNameFault.NotAmongNames"/>; otherwise empty.</param>
    public static CommonNameFault Check(X500DistinguishedName subject, IReadOnlySet<Identifier> names, out string commonName)
    {
        commonName = string.Empty;

        // Loading does not decode the subject. Enumerating it decodes the Name, and reading a
        // component's value decodes that value's string, which can be malformed in a Name that is
        // DER (a PrintableString holding '|'). Both throw, so every component's value is read here,
        // inside the guard, whether or not it is a common name.
        List<string?> commonNames = [];

        try
        {
            foreach (X500RelativeDistinguishedName component in subject.EnumerateRelativeDistinguishedNames())
            {
                if (component.HasMultipleElements)
                {
                    return CommonNameFault.MultiValuedComponent;
                }

                // Null is a value that is not a string.
                string? value = component.GetSingleElementValue();

                if (component.GetSingleElementType().Value is CommonNameOid)
                {
                    commonNames.Add(value);
                }
            }
        }
        catch (CryptographicException)
        {
            return CommonNameFault.MalformedSubject;
        }

        foreach (string? value in commonNames)
        {
            if (value is null)
            {
                return CommonNameFault.NotAString;
            }

            if (value.Length > 0 && !IsAmong(value, names))
            {
                commonName = value;

                return CommonNameFault.NotAmongNames;
            }
        }

        return commonNames.Count > 1 ? CommonNameFault.Several : CommonNameFault.None;
    }

    /// <summary>A common name is one of the names if it reads as a DNS name or an IP address among them.</summary>
    private static bool IsAmong(string commonName, IReadOnlySet<Identifier> names)
    {
        IdentifierParseResult dnsName = Identifier.Parse("dns", commonName);

        if (dnsName.IsValid)
        {
            return names.Contains(dnsName.Identifier);
        }

        IdentifierParseResult address = Identifier.Parse("ip", commonName);

        return address.IsValid && names.Contains(address.Identifier);
    }
}
