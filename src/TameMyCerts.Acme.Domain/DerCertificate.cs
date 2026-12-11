using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace TameMyCerts.Acme.Domain;

/// <summary>
/// A certificate read from exactly the DER of one certificate, which is what every certificate this
/// ACME Server is handed is meant to be: the one a client presents for revocation (RFC 8555 §7.6),
/// the one the Certification Authority issues and the issuers it returns, its own certificates in
/// the directory, and the one a Validation Target presents for tls-alpn-01.
/// </summary>
/// <remarks>
/// The platform's loader takes the first certificate out of whatever it is handed: PEM text, BER
/// with an indefinite length, DER with bytes after it, two certificates back to back. What it read
/// is then not the bytes that were sent, so the bytes are held to one DER value first. It also
/// loads a certificate whose extensions cannot be read afterwards, so they are read once here and
/// such a certificate is refused like any other that cannot be read.
/// </remarks>
public static class DerCertificate
{
    /// <summary>Loads the certificate, which the caller owns.</summary>
    /// <exception cref="CryptographicException">
    /// The bytes are not exactly one DER encoded SEQUENCE, or the platform cannot read them as an
    /// X.509 certificate, or cannot read its extensions.
    /// </exception>
    public static X509Certificate2 Load(byte[] encoded)
    {
        ArgumentNullException.ThrowIfNull(encoded);

        try
        {
            AsnReader reader = new(encoded, AsnEncodingRules.DER);
            reader.ReadSequence();
            reader.ThrowIfNotEmpty();
        }
        catch (AsnContentException exception)
        {
            throw new CryptographicException("The bytes are not exactly the DER of one certificate.", exception);
        }

        X509Certificate2 certificate = X509CertificateLoader.LoadCertificate(encoded);

        try
        {
            // The loader takes an extension whose OBJECT IDENTIFIER is not valid DER; reading the
            // extensions then throws ArgumentException, which no caller would refuse.
            _ = certificate.Extensions;
        }
        catch (ArgumentException exception)
        {
            // Stryker disable once Statement: disposing frees native memory early and changes no answer
            certificate.Dispose();
            throw new CryptographicException("The platform cannot read the certificate's extensions.", exception);
        }

        return certificate;
    }
}
