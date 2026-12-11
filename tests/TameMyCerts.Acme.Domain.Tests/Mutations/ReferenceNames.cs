using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace TameMyCerts.Acme.Tests;

/// <summary>
/// The names in a mutated CSR as the platform's own decoder reads them, independently of the code
/// under test: what a mutation test compares the ACME Server's reading with. Written as
/// <c>dns:name</c> (lowercase) and <c>ip:address</c>.
/// </summary>
public static class ReferenceNames
{
    /// <summary>
    /// The CSR's names, read only once the platform has loaded it with its signature verified;
    /// null when it cannot load it so, or cannot decode one of its subject alternative name
    /// extensions.
    /// </summary>
    public static IReadOnlySet<string>? OfSigningRequest(byte[] signingRequest)
    {
        CertificateRequest request;

        try
        {
            request = CertificateRequest.LoadSigningRequest(signingRequest, HashAlgorithmName.SHA256, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
        }
        catch (CryptographicException)
        {
            return null;
        }

        HashSet<string> names = new(StringComparer.Ordinal);

        foreach (X509Extension extension in request.CertificateExtensions.Where(extension => extension.Oid?.Value is "2.5.29.17"))
        {
            if (OfExtension(extension.RawData) is not IReadOnlySet<string> read)
            {
                return null;
            }

            names.UnionWith(read);
        }

        return names;
    }

    /// <summary>The names of one subject alternative name extension value, or null when the platform cannot decode it.</summary>
    public static IReadOnlySet<string>? OfExtension(byte[] rawData)
    {
        try
        {
            X509SubjectAlternativeNameExtension extension = new(rawData);

            return new HashSet<string>(
                extension.EnumerateDnsNames().Select(name => "dns:" + name.ToLowerInvariant())
                    .Concat(extension.EnumerateIPAddresses().Select(address => "ip:" + address)),
                StringComparer.Ordinal);
        }
        catch (CryptographicException)
        {
            return null;
        }
    }
}
