namespace TameMyCerts.Acme.Domain;

/// <summary>
/// The object identifiers that more than one part of the Domain reads, declared once. An extended
/// key usage has its home on the class whose rule it names instead.
/// </summary>
internal static class Oids
{
    /// <summary>
    /// <c>szOID_CERTIFICATE_TEMPLATE</c>, the certificate template information extension: the
    /// template a certificate was issued under, by object identifier and version.
    /// </summary>
    public const string CertificateTemplateInformation = "1.3.6.1.4.1.311.21.7";

    /// <summary>rsaEncryption, the algorithm of an RSA SubjectPublicKeyInfo (RFC 8017).</summary>
    public const string RsaEncryption = "1.2.840.113549.1.1.1";
}
