using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// Builds the Validation Certificate a client presents for a tls-alpn-01 Challenge (RFC 8737 §3),
/// conforming by default and bent in one way at a time for the tests that need a non-conforming
/// one.
/// </summary>
public sealed class ValidationCertificateBuilder
{
    /// <summary>id-ce-subjectAltName (RFC 5280 §4.2.1.6), for the shapes the platform's builder cannot produce.</summary>
    private const string SubjectAlternativeNameOid = "2.5.29.17";

    private readonly SubjectAlternativeNameBuilder _names = new();
    private readonly List<X509Extension> _additional = [];
    private bool _hasNames;
    private byte[]? _rawSubjectAlternativeName;
    private byte[]? _acmeIdentifierValue;
    private bool _critical = true;

    /// <summary>SHA-256 of the Key Authorization: what the acmeIdentifier extension carries, computed here so the test does not trust the code under test for it.</summary>
    public static byte[] DigestOf(string keyAuthorization) => SHA256.HashData(Encoding.ASCII.GetBytes(keyAuthorization));

    public ValidationCertificateBuilder WithDnsName(string name)
    {
        _names.AddDnsName(name);
        _hasNames = true;

        return this;
    }

    public ValidationCertificateBuilder WithIpAddress(string address)
    {
        _names.AddIpAddress(IPAddress.Parse(address));
        _hasNames = true;

        return this;
    }

    public ValidationCertificateBuilder WithEmailAddress(string address)
    {
        _names.AddEmailAddress(address);
        _hasNames = true;

        return this;
    }

    /// <summary>A subject alternative name extension with exactly these DER bytes as its value, for shapes the platform's builder cannot produce.</summary>
    public ValidationCertificateBuilder WithRawSubjectAlternativeName(byte[] der)
    {
        _rawSubjectAlternativeName = der;

        return this;
    }

    /// <summary>The acmeIdentifier extension as RFC 8737 §3 defines it: an OCTET STRING of the Key Authorization's SHA-256 digest.</summary>
    public ValidationCertificateBuilder WithKeyAuthorization(string keyAuthorization) => WithDigest(DigestOf(keyAuthorization));

    /// <summary>The acmeIdentifier extension holding these bytes as its OCTET STRING, whatever their length.</summary>
    public ValidationCertificateBuilder WithDigest(byte[] digest)
    {
        AsnWriter writer = new(AsnEncodingRules.DER);
        writer.WriteOctetString(digest);
        _acmeIdentifierValue = writer.Encode();

        return this;
    }

    /// <summary>The acmeIdentifier extension with exactly these DER bytes as its value.</summary>
    public ValidationCertificateBuilder WithRawAcmeIdentifier(byte[] der)
    {
        _acmeIdentifierValue = der;

        return this;
    }

    /// <summary>One more extension after the others, which may repeat one of them: a second instance RFC 5280 §4.2 forbids.</summary>
    public ValidationCertificateBuilder WithAdditionalExtension(X509Extension extension)
    {
        _additional.Add(extension);

        return this;
    }

    public ValidationCertificateBuilder WithAcmeIdentifierNotCritical()
    {
        _critical = false;

        return this;
    }

    /// <summary>The certificate with its private key, as a TLS listener needs it.</summary>
    public X509Certificate2 Build()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateRequest request = new("CN=acme-tls-01 validation", key, HashAlgorithmName.SHA256);

        if (_rawSubjectAlternativeName is not null)
        {
            request.CertificateExtensions.Add(new X509Extension(SubjectAlternativeNameOid, _rawSubjectAlternativeName, critical: false));
        }
        else if (_hasNames)
        {
            request.CertificateExtensions.Add(_names.Build());
        }

        if (_acmeIdentifierValue is not null)
        {
            request.CertificateExtensions.Add(new X509Extension(ValidationCertificate.AcmeIdentifierOid, _acmeIdentifierValue, _critical));
        }

        // The platform's builder refuses a second instance of an extension, so each additional one
        // goes in under a stand-in identifier of the same encoded length and is renamed afterwards.
        // The stand-in differs per position, so the same extension can be added more than once.
        List<(byte[] StandIn, byte[] Real)> renames = [];

        foreach (X509Extension extension in _additional)
        {
            byte[] real = EncodedOid(extension.Oid!.Value!);
            byte[] standIn = (byte[])real.Clone();
            standIn[^1] ^= (byte)(0x40 | renames.Count);
            renames.Add((standIn, real));
            request.CertificateExtensions.Add(new X509Extension(new AsnEncodedData(DecodedOid(standIn), extension.RawData), extension.Critical));
        }

        using X509Certificate2 created = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddMinutes(-5),
            DateTimeOffset.UtcNow.AddHours(1));
        using X509Certificate2 ephemeral = renames.Count is 0 ? created : Renamed(created, key, renames);

        // Round-tripped through PKCS #12 so that the key lands in a container the platform's TLS
        // stack can use to serve a handshake; an ephemeral key cannot.
        return X509CertificateLoader.LoadPkcs12(ephemeral.Export(X509ContentType.Pfx), null);
    }

    private static byte[] EncodedOid(string oid)
    {
        AsnWriter writer = new(AsnEncodingRules.DER);
        writer.WriteObjectIdentifier(oid);

        return writer.Encode();
    }

    private static string DecodedOid(byte[] encoded) => new AsnReader(encoded, AsnEncodingRules.DER).ReadObjectIdentifier();

    /// <summary>The certificate with each stand-in identifier replaced by the real one in its to-be-signed part, signed again by its own key.</summary>
    private static X509Certificate2 Renamed(X509Certificate2 certificate, ECDsa key, List<(byte[] StandIn, byte[] Real)> renames)
    {
        AsnReader outer = new AsnReader(certificate.RawData, AsnEncodingRules.DER).ReadSequence();
        byte[] toBeSigned = outer.ReadEncodedValue().ToArray();
        byte[] signatureAlgorithm = outer.ReadEncodedValue().ToArray();

        foreach ((byte[] standIn, byte[] real) in renames)
        {
            int at = toBeSigned.AsSpan().IndexOf(standIn);
            real.CopyTo(toBeSigned, at);
        }

        AsnWriter writer = new(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteEncodedValue(toBeSigned);
            writer.WriteEncodedValue(signatureAlgorithm);
            writer.WriteBitString(key.SignData(toBeSigned, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
        }

        using X509Certificate2 renamed = X509CertificateLoader.LoadCertificate(writer.Encode());

        return renamed.CopyWithPrivateKey(key);
    }

    /// <summary>The DER encoding of the certificate alone, as a handshake yields it.</summary>
    public byte[] BuildDer()
    {
        using X509Certificate2 certificate = Build();

        return certificate.Export(X509ContentType.Cert);
    }
}
