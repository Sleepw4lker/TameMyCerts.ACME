using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace TameMyCerts.Acme.Domain.Tests;

/// <summary>
/// A key and the certificates it issues: what the chain tests build hierarchies of, each
/// certificate carrying the key identifiers of its own key and of the key that signed it.
/// </summary>
internal sealed class SigningKey : IDisposable
{
    private static readonly DateTimeOffset s_notBefore = new(2026, 3, 1, 12, 0, 0, TimeSpan.Zero);

    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public SigningKey() => PublicKey = new PublicKey(_key);

    public PublicKey PublicKey { get; }

    /// <summary>
    /// A certificate for <paramref name="subjectKey"/> under <paramref name="subject"/>, which this
    /// key signs as <paramref name="issuer"/>.
    /// </summary>
    public X509Certificate2 Issue(string subject, SigningKey subjectKey, string issuer, bool certificationAuthority = true, byte serialNumber = 1)
    {
        CertificateRequest request = new(new X500DistinguishedName(subject), subjectKey.PublicKey, HashAlgorithmName.SHA256);

        if (certificationAuthority)
        {
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        }

        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(subjectKey.PublicKey, false));
        request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromSubjectKeyIdentifier(
            new X509SubjectKeyIdentifierExtension(PublicKey, false)));

        return request.Create(
            new X500DistinguishedName(issuer), X509SignatureGenerator.CreateForECDsa(_key), s_notBefore, s_notBefore.AddYears(10), [serialNumber]);
    }

    /// <summary>A self-signed certificate under the given name.</summary>
    public X509Certificate2 SelfSigned(string subject, byte serialNumber = 1) => Issue(subject, this, subject, serialNumber: serialNumber);

    public void Dispose() => _key.Dispose();
}
