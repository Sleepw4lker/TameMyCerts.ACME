using System.Buffers.Text;
using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace TameMyCerts.Acme.Server.Tests.Harness;

/// <summary>
/// Builds the CSRs the target clients send, so that a test states the shape it is about: certbot
/// sends no subject at all; Posh-ACME, lego and acme.sh leave the common name out for long or
/// IP-valued names; simple-acme puts the first name in the common name too.
/// </summary>
public static class CertificateSigningRequests
{
    /// <summary>A CSR naming only the Identifiers, in a subject alternative name extension, with no subject.</summary>
    public static byte[] WithoutSubject(AsymmetricAlgorithm key, params string[] names) =>
        Build(key, new X500DistinguishedName(string.Empty), names);

    /// <summary>A CSR with the first name as common name as well as in the subject alternative names.</summary>
    public static byte[] WithCommonName(AsymmetricAlgorithm key, params string[] names) =>
        Build(key, new X500DistinguishedName($"CN={names[0]}"), names);

    /// <summary>A CSR with a common name and no subject alternative name extension at all.</summary>
    public static byte[] CommonNameOnly(AsymmetricAlgorithm key, string name) =>
        Build(key, new X500DistinguishedName($"CN={name}"), []);

    /// <summary>A CSR with whatever subject the test wants, and the names in the subject alternative names.</summary>
    public static byte[] WithSubject(AsymmetricAlgorithm key, string subject, params string[] names) =>
        Build(key, new X500DistinguishedName(subject), names);

    /// <summary>A CSR with a subject the test encodes itself, such as one no string form can express, and the names in the subject alternative names.</summary>
    public static byte[] WithSubject(AsymmetricAlgorithm key, X500DistinguishedName subject, params string[] names) =>
        Build(key, subject, names);

    /// <summary>A CSR whose subject alternative names carry a user principal name beside the names.</summary>
    public static byte[] WithUserPrincipalName(AsymmetricAlgorithm key, string userPrincipalName, params string[] names) =>
        Build(key, new X500DistinguishedName(string.Empty), names, builder => builder.AddUserPrincipalName(userPrincipalName));

    /// <summary>A CSR naming the Identifiers and asking for the given extended key usages, as a deliberately configured client might.</summary>
    public static byte[] WithExtendedKeyUsages(AsymmetricAlgorithm key, IReadOnlyList<string> usages, params string[] names) =>
        Build(key, new X500DistinguishedName(string.Empty), names, extensions: request => AddExtendedKeyUsages(request, usages));

    /// <summary>A CSR with the first name as common name as well as in the subject alternative names, asking for the given extended key usages.</summary>
    public static byte[] WithCommonNameAndExtendedKeyUsages(AsymmetricAlgorithm key, IReadOnlyList<string> usages, params string[] names) =>
        Build(key, new X500DistinguishedName($"CN={names[0]}"), names, extensions: request => AddExtendedKeyUsages(request, usages));

    /// <summary>A CSR naming the Identifiers that the test then adds attributes or extensions to.</summary>
    public static byte[] Customised(AsymmetricAlgorithm key, Action<CertificateRequest> customise, params string[] names) =>
        Build(key, new X500DistinguishedName(string.Empty), names, extensions: customise);

    /// <summary>A CSR that names the given signature algorithm identifier whatever its signature really is, for algorithms the platform has no mapping for.</summary>
    public static byte[] WithSignatureAlgorithm(RSA key, string signatureAlgorithm, params string[] names)
    {
        CertificateRequest request = new(new X500DistinguishedName(string.Empty), key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        SubjectAlternativeNameBuilder alternativeNames = new();

        foreach (string name in names)
        {
            alternativeNames.AddDnsName(name);
        }

        request.CertificateExtensions.Add(alternativeNames.Build());

        return request.CreateSigningRequest(new LabelledSignatureGenerator(key, signatureAlgorithm));
    }

    /// <summary>
    /// A CSR for an RSA key with the modulus of a real key but public exponent 1, whose signature
    /// verifies although nobody holds a private key for it.
    /// </summary>
    public static byte[] WithRsaExponentOne(RSA key, params string[] names)
    {
        ExponentOneSignatureGenerator generator = new(key.ExportParameters(false).Modulus!);
        CertificateRequest request = new(new X500DistinguishedName(string.Empty), generator.PublicKey, HashAlgorithmName.SHA256);
        SubjectAlternativeNameBuilder alternativeNames = new();

        foreach (string name in names)
        {
            alternativeNames.AddDnsName(name);
        }

        request.CertificateExtensions.Add(alternativeNames.Build());

        return request.CreateSigningRequest(generator);
    }

    /// <summary>A self-signed certificate that names the given signature algorithm identifier, as <see cref="WithSignatureAlgorithm"/> does for a CSR.</summary>
    public static X509Certificate2 SelfSignedWithSignatureAlgorithm(RSA key, string signatureAlgorithm, string name)
    {
        CertificateRequest request = new($"CN={name}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        DateTimeOffset now = DateTimeOffset.UtcNow;

        return request.Create(
            request.SubjectName,
            new LabelledSignatureGenerator(key, signatureAlgorithm),
            now.AddDays(-1),
            now.AddDays(1),
            [0x01, 0x02, 0x03]);
    }

    /// <summary>
    /// A CSR for the RSA key whose rsaEncryption AlgorithmIdentifier leaves the NULL parameters
    /// out: the same key as the platform's own encoding, two octets shorter. No target client sends
    /// it, but the platform reads it.
    /// </summary>
    public static byte[] WithRsaKeyWithoutNullParameters(RSA key, params string[] names)
    {
        AsnWriter writer = new(AsnEncodingRules.DER);
        writer.PushSequence();
        writer.PushSequence();
        writer.WriteObjectIdentifier("1.2.840.113549.1.1.1");
        writer.PopSequence();
        writer.WriteBitString(key.ExportRSAPublicKey());
        writer.PopSequence();
        var publicKey = PublicKey.CreateFromSubjectPublicKeyInfo(writer.Encode(), out _);
        CertificateRequest request = new(new X500DistinguishedName(string.Empty), publicKey, HashAlgorithmName.SHA256);
        SubjectAlternativeNameBuilder alternativeNames = new();

        foreach (string name in names)
        {
            alternativeNames.AddDnsName(name);
        }

        request.CertificateExtensions.Add(alternativeNames.Build());

        return request.CreateSigningRequest(X509SignatureGenerator.CreateForRSA(key, RSASignaturePadding.Pkcs1));
    }

    /// <summary>A fresh RSA key, which several of the target clients generate by default.</summary>
    public static RSA NewRsaKey() => RSA.Create(2048);

    /// <summary>The finalize payload carrying a CSR (RFC 8555 §7.4): base64url with no padding.</summary>
    public static string Payload(byte[] certificateSigningRequest) =>
        $$"""{"csr":"{{Base64Url.EncodeToString(certificateSigningRequest)}}"}""";

    /// <summary>A fresh key of the kind most clients generate by default.</summary>
    public static ECDsa NewKey() => ECDsa.Create(ECCurve.NamedCurves.nistP256);

    private static void AddExtendedKeyUsages(CertificateRequest request, IReadOnlyList<string> usages)
    {
        OidCollection collection = [];

        foreach (string usage in usages)
        {
            collection.Add(new Oid(usage));
        }

        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(collection, critical: false));
    }

    private static byte[] Build(
        AsymmetricAlgorithm key,
        X500DistinguishedName subject,
        string[] names,
        Action<SubjectAlternativeNameBuilder>? more = null,
        Action<CertificateRequest>? extensions = null)
    {
        CertificateRequest request = key switch
        {
            ECDsa ecdsa => new CertificateRequest(subject, ecdsa, HashAlgorithmName.SHA256),
            RSA rsa => new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
            _ => throw new ArgumentOutOfRangeException(nameof(key)),
        };

        if (names.Length > 0 || more is not null)
        {
            SubjectAlternativeNameBuilder alternativeNames = new();
            more?.Invoke(alternativeNames);

            foreach (string name in names)
            {
                if (IPAddress.TryParse(name, out IPAddress? address))
                {
                    alternativeNames.AddIpAddress(address);
                }
                else
                {
                    alternativeNames.AddDnsName(name);
                }
            }

            request.CertificateExtensions.Add(alternativeNames.Build());
        }

        extensions?.Invoke(request);

        return request.CreateSigningRequest();
    }
}
