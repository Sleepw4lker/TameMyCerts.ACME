using System.Formats.Asn1;
using System.Security.Cryptography.X509Certificates;

namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>
/// Reads the key identifiers of a certificate: the issuer's, from its authority key identifier
/// extension (RFC 5280 §4.2.1.1), and its own, from its subject key identifier extension
/// (RFC 5280 §4.2.1.2).
/// </summary>
/// <remarks>
/// The extensions' bytes arrive undecoded, from a certificate a client presents for revocation
/// (anyone's to make) or from what a Certification Authority handed back, and the platform's
/// decoder throws on the first malformed one. They are read here instead, where the coverage floor
/// holds (ADR 0010), and what cannot be read is reported rather than thrown: the caller then treats
/// the certificate as naming no key identifier, or refuses it.
/// </remarks>
public static class KeyIdentifiers
{
    /// <summary><c>id-ce-authorityKeyIdentifier</c>.</summary>
    public const string AuthorityKeyIdentifierOid = "2.5.29.35";

    /// <summary><c>id-ce-subjectKeyIdentifier</c>.</summary>
    public const string SubjectKeyIdentifierOid = "2.5.29.14";

    private static readonly Asn1Tag s_keyIdentifierTag = new(TagClass.ContextSpecific, 0);
    private static readonly Asn1Tag s_authorityCertIssuerTag = new(TagClass.ContextSpecific, 1);
    private static readonly Asn1Tag s_authorityCertSerialNumberTag = new(TagClass.ContextSpecific, 2);

    /// <summary>
    /// Reads the issuer's key identifier from the authority key identifier extensions among these:
    /// the first keyIdentifier one of them carries, as uppercase hex, or null when none does.
    /// </summary>
    /// <param name="extensions">The certificate's extensions, as the platform loaded them.</param>
    /// <param name="keyIdentifier">The key identifier, or null when there is none or it cannot be read.</param>
    /// <returns>False when such an extension is not exactly the DER of an AuthorityKeyIdentifier.</returns>
    public static bool TryReadAuthorityKeyIdentifier(IEnumerable<X509Extension> extensions, out string? keyIdentifier) =>
        TryRead(extensions, AuthorityKeyIdentifierOid, ReadAuthorityKeyIdentifier, out keyIdentifier);

    /// <summary>
    /// Reads the certificate's own key identifier from the subject key identifier extensions among
    /// these: the first one's, as uppercase hex, or null when there is none.
    /// </summary>
    /// <param name="extensions">The certificate's extensions, as the platform loaded them.</param>
    /// <param name="keyIdentifier">The key identifier, or null when there is none or it cannot be read.</param>
    /// <returns>False when such an extension is not exactly the DER of a SubjectKeyIdentifier.</returns>
    public static bool TryReadSubjectKeyIdentifier(IEnumerable<X509Extension> extensions, out string? keyIdentifier) =>
        TryRead(extensions, SubjectKeyIdentifierOid, value => value.ReadOctetString(), out keyIdentifier);

    private static bool TryRead(
        IEnumerable<X509Extension> extensions,
        string oid,
        Func<AsnReader, byte[]?> read,
        out string? keyIdentifier)
    {
        keyIdentifier = null;

        foreach (X509Extension extension in extensions)
        {
            if (!string.Equals(extension.Oid!.Value, oid, StringComparison.Ordinal))
            {
                continue;
            }

            byte[]? found;

            try
            {
                // RFC 5280 §4.1: the extension value is exactly the DER of its structure, so bytes
                // after it make it invalid rather than being ignored.
                AsnReader value = new(extension.RawData, AsnEncodingRules.DER);
                found = read(value);
                value.ThrowIfNotEmpty();
            }
            catch (AsnContentException)
            {
                // AsnReader reports every malformed encoding this way, so nothing wider is caught.
                keyIdentifier = null;

                return false;
            }

            keyIdentifier ??= found is null ? null : Convert.ToHexString(found);
        }

        return true;
    }

    private static byte[]? ReadAuthorityKeyIdentifier(AsnReader value)
    {
        // AuthorityKeyIdentifier ::= SEQUENCE {
        //   keyIdentifier             [0] KeyIdentifier           OPTIONAL,
        //   authorityCertIssuer       [1] GeneralNames            OPTIONAL,
        //   authorityCertSerialNumber [2] CertificateSerialNumber OPTIONAL }
        AsnReader fields = value.ReadSequence();
        byte[]? keyIdentifier = fields.HasData && fields.PeekTag().HasSameClassAndValue(s_keyIdentifierTag)
            ? fields.ReadOctetString(s_keyIdentifierTag)
            : null;

        if (fields.HasData && fields.PeekTag().HasSameClassAndValue(s_authorityCertIssuerTag))
        {
            AsnReader issuer = fields.ReadSequence(s_authorityCertIssuerTag);

            while (issuer.HasData)
            {
                issuer.ReadEncodedValue();
            }
        }

        if (fields.HasData)
        {
            fields.ReadInteger(s_authorityCertSerialNumberTag);
        }

        fields.ThrowIfNotEmpty();

        return keyIdentifier;
    }
}
