using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace TameMyCerts.Acme.Domain.Tests.Issuance;

/// <summary>A two-tier PKI that issues whatever a test asks for, so that the chain logic has real certificates to arrange.</summary>
internal sealed class TestPki : IDisposable
{
    private static readonly DateTimeOffset s_notBefore = new(2026, 3, 1, 12, 0, 0, TimeSpan.Zero);

    private readonly ECDsa _rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly ECDsa _issuingKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public TestPki()
    {
        CertificateRequest root = new(new X500DistinguishedName("CN=Test Root"), _rootKey, HashAlgorithmName.SHA256);
        root.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        root.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(root.PublicKey, false));
        Root = root.CreateSelfSigned(s_notBefore, s_notBefore.AddYears(20));

        CertificateRequest issuing = new(new X500DistinguishedName("CN=Test Issuing"), _issuingKey, HashAlgorithmName.SHA256);
        issuing.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        issuing.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(issuing.PublicKey, false));
        Issuing = issuing.Create(Root, s_notBefore, s_notBefore.AddYears(10), [0x01]).CopyWithPrivateKey(_issuingKey);
    }

    public X509Certificate2 Root { get; }

    public X509Certificate2 Issuing { get; }

    public string IssuingKeyIdentifier =>
        Issuing.Extensions.OfType<X509SubjectKeyIdentifierExtension>().Single().SubjectKeyIdentifier!;

    /// <summary>The issuing CA after a key renewal: the same subject under a new key, which is what a renewed CA certificate is.</summary>
    public X509Certificate2 RenewedIssuing()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateRequest renewed = new(Issuing.SubjectName, key, HashAlgorithmName.SHA256);
        renewed.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        renewed.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(renewed.PublicKey, false));

        return renewed.Create(Root, s_notBefore, s_notBefore.AddYears(10), [0x04]);
    }

    /// <summary>Issues from the given CA for the given key and names, with the authority key identifier and serial number shaped as asked, any further extensions and the subject given.</summary>
    public static X509Certificate2 Issue(
        X509Certificate2 issuer,
        PublicKey key,
        IEnumerable<string> dnsNames,
        IEnumerable<IPAddress>? addresses = null,
        X509AuthorityKeyIdentifierExtension? authorityKeyIdentifier = null,
        byte[]? serialNumber = null,
        IEnumerable<X509Extension>? extensions = null,
        X500DistinguishedName? subject = null)
    {
        // The subject a Certification Authority writes from a CSR that repeats its first name as the common name.
        CertificateRequest request = new(subject ?? new X500DistinguishedName("CN=www.example.test"), key, HashAlgorithmName.SHA256);
        SubjectAlternativeNameBuilder names = new();

        foreach (string dnsName in dnsNames)
        {
            names.AddDnsName(dnsName);
        }

        foreach (IPAddress address in addresses ?? [])
        {
            names.AddIpAddress(address);
        }

        request.CertificateExtensions.Add(names.Build());

        if (authorityKeyIdentifier is not null)
        {
            request.CertificateExtensions.Add(authorityKeyIdentifier);
        }

        foreach (X509Extension extension in extensions ?? [])
        {
            request.CertificateExtensions.Add(extension);
        }

        // Signed through a generator, so that the key may be of another algorithm than the issuer's.
        using ECDsa issuerKey = issuer.GetECDsaPrivateKey()!;

        return request.Create(
            issuer.SubjectName, X509SignatureGenerator.CreateForECDsa(issuerKey), s_notBefore, s_notBefore.AddYears(1), serialNumber ?? [0x02, 0x03]);
    }

    /// <summary>Issues a certificate whose subject alternative names extension carries the given bytes as they are.</summary>
    public static X509Certificate2 IssueWithRawNames(X509Certificate2 issuer, PublicKey key, byte[] extensionValue)
    {
        CertificateRequest request = new(new X500DistinguishedName("CN=leaf"), key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509Extension("2.5.29.17", extensionValue, false));

        return request.Create(issuer, s_notBefore, s_notBefore.AddYears(1), [0x02, 0x03]);
    }

    /// <summary>A CSR for the key, signed by the key, whose subject alternative names extension carries the given bytes as they are.</summary>
    public static byte[] SigningRequestWithRawNames(ECDsa key, byte[] extensionValue)
    {
        CertificateRequest request = new(new X500DistinguishedName(string.Empty), key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509Extension("2.5.29.17", extensionValue, false));

        return request.CreateSigningRequest();
    }

    /// <summary>
    /// A CSR for the key, signed by the key, built by hand because the platform will not write what some tests need:
    /// one PKCS#9 extension request attribute per extension list, each list holding its extensions in the order given,
    /// so that an extension can be repeated within a list and a second attribute can be added.
    /// </summary>
    public static byte[] SigningRequestWithExtensionRequests(ECDsa key, params (string Oid, byte[] Value)[][] extensionRequests)
    {
        AsnWriter info = new(AsnEncodingRules.DER);

        using (info.PushSequence())
        {
            info.WriteInteger(0);
            info.WriteEncodedValue(new X500DistinguishedName(string.Empty).RawData);
            info.WriteEncodedValue(key.ExportSubjectPublicKeyInfo());

            using (info.PushSetOf(new Asn1Tag(TagClass.ContextSpecific, 0)))
            {
                foreach ((string Oid, byte[] Value)[] extensions in extensionRequests)
                {
                    using (info.PushSequence())
                    {
                        info.WriteObjectIdentifier("1.2.840.113549.1.9.14");

                        using (info.PushSetOf())
                        using (info.PushSequence())
                        {
                            foreach ((string oid, byte[] value) in extensions)
                            {
                                using (info.PushSequence())
                                {
                                    info.WriteObjectIdentifier(oid);
                                    info.WriteOctetString(value);
                                }
                            }
                        }
                    }
                }
            }
        }

        byte[] signed = info.Encode();
        AsnWriter request = new(AsnEncodingRules.DER);

        using (request.PushSequence())
        {
            request.WriteEncodedValue(signed);

            using (request.PushSequence())
            {
                request.WriteObjectIdentifier("1.2.840.10045.4.3.2");
            }

            request.WriteBitString(key.SignData(signed, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
        }

        return request.Encode();
    }

    /// <summary>A CSR for the key and names, signed by the key.</summary>
    public static byte[] SigningRequest(ECDsa key, X500DistinguishedName subject, IEnumerable<string> dnsNames, IEnumerable<IPAddress>? addresses = null)
    {
        CertificateRequest request = new(subject, key, HashAlgorithmName.SHA256);
        SubjectAlternativeNameBuilder names = new();
        bool any = false;

        foreach (string dnsName in dnsNames)
        {
            names.AddDnsName(dnsName);
            any = true;
        }

        foreach (IPAddress address in addresses ?? [])
        {
            names.AddIpAddress(address);
            any = true;
        }

        if (any)
        {
            request.CertificateExtensions.Add(names.Build());
        }

        return request.CreateSigningRequest();
    }

    /// <summary>
    /// The RSA key as a SubjectPublicKeyInfo whose rsaEncryption AlgorithmIdentifier leaves the
    /// NULL parameters out: the same key as the platform's own encoding, two octets shorter.
    /// </summary>
    public static PublicKey RsaKeyWithoutNullParameters(RSA key)
    {
        AsnWriter writer = new(AsnEncodingRules.DER);
        writer.PushSequence();
        writer.PushSequence();
        writer.WriteObjectIdentifier("1.2.840.113549.1.1.1");
        writer.PopSequence();
        writer.WriteBitString(key.ExportRSAPublicKey());
        writer.PopSequence();

        return PublicKey.CreateFromSubjectPublicKeyInfo(writer.Encode(), out _);
    }

    /// <summary>A CSR for the RSA key and names, signed by the key, whose key leaves the NULL parameters out (see <see cref="RsaKeyWithoutNullParameters"/>).</summary>
    public static byte[] SigningRequestWithoutNullParameters(RSA key, params string[] dnsNames)
    {
        CertificateRequest request = new(new X500DistinguishedName(string.Empty), RsaKeyWithoutNullParameters(key), HashAlgorithmName.SHA256);
        SubjectAlternativeNameBuilder names = new();

        foreach (string dnsName in dnsNames)
        {
            names.AddDnsName(dnsName);
        }

        request.CertificateExtensions.Add(names.Build());

        return request.CreateSigningRequest(X509SignatureGenerator.CreateForRSA(key, RSASignaturePadding.Pkcs1));
    }

    public void Dispose()
    {
        Root.Dispose();
        Issuing.Dispose();
        _rootKey.Dispose();
        _issuingKey.Dispose();
    }
}
