using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// Judges the Validation Certificate a host presented for a <c>tls-alpn-01</c> Challenge against
/// what RFC 8737 §3 and RFC 8738 §6 require of it.
/// </summary>
/// <remarks>
/// Every check is strict, as the RFC words them: no extension more than once (RFC 5280 §4.2), so
/// no second copy goes unread; exactly one subject alternative name, and it is the Identifier; an
/// <c>acmeIdentifier</c> extension that is present, critical, and holds the SHA-256 digest of the
/// Key Authorization. A shared listener's certificate for many names, or an extension a TLS stack
/// would silently ignore, proves nothing. The reasons given name only the Identifier or the OID of a
/// repeated extension, never what the certificate says instead: a shared listener's certificate may
/// name other hosts behind the same listener.
/// </remarks>
public static class ValidationCertificate
{
    /// <summary>The <c>id-pe-acmeIdentifier</c> extension (RFC 8737 §6.1).</summary>
    public const string AcmeIdentifierOid = "1.3.6.1.5.5.7.1.31";

    /// <summary>The extension's value is an OCTET STRING of exactly a SHA-256 digest.</summary>
    private const int DigestLength = 32;

    /// <summary>
    /// Whether the certificate proves the Identifier for the Key Authorization whose digest is
    /// given: success, or an <c>unauthorized</c> failure whose detail names the check that failed
    /// and the target the certificate came from.
    /// </summary>
    public static ChallengeValidationOutcome Judge(
        X509Certificate2 certificate,
        Identifier identifier,
        ReadOnlySpan<byte> expectedDigest,
        string target)
    {
        string? fault = JudgeRepeatedExtension(certificate)
            ?? JudgeSubjectAlternativeName(certificate, identifier)
            ?? JudgeAcmeIdentifier(certificate, expectedDigest);

        return fault is null
            ? ChallengeValidationOutcome.Success
            : ChallengeValidationOutcome.Failure(
                AcmeProblemTypes.Unauthorized,
                $"The Validation Certificate presented by {target} {fault}. " +
                "Check that it was created by the client holding this Account's key, for this Challenge.");
    }

    /// <summary>
    /// Which extension the certificate carries more than once, as a predicate of the certificate, or
    /// null. RFC 5280 §4.2 allows each extension at most once; a second copy would leave the other
    /// checks reading one instance and ignoring the rest. The detail names only the OID.
    /// </summary>
    private static string? JudgeRepeatedExtension(X509Certificate2 certificate)
    {
        HashSet<string> seen = new(StringComparer.Ordinal);

        foreach (X509Extension extension in certificate.Extensions)
        {
            string oid = extension.Oid!.Value!;

            if (!seen.Add(oid))
            {
                return $"carries the extension {ProblemDetail.Echo(oid)} more than once";
            }
        }

        return null;
    }

    /// <summary>What is wrong with the subject alternative name, as a predicate of the certificate, or null.</summary>
    private static string? JudgeSubjectAlternativeName(X509Certificate2 certificate, Identifier identifier)
    {
        int entries = 0;
        bool matched = false;

        foreach (X509SubjectAlternativeNameExtension extension in certificate.Extensions.OfType<X509SubjectAlternativeNameExtension>())
        {
            // The same reader as for a CSR and an issued certificate, so that bytes it refuses there
            // are not accepted here.
            if (SubjectAlternativeNames.ReadEntries(extension) is not { } names)
            {
                return "carries a subject alternative name extension that cannot be read";
            }

            foreach (GeneralName name in names)
            {
                entries++;
                // Stryker disable once Assignment: matched is read only when the subject alternative names hold exactly one entry, and for one entry ^= on false gives what |= gives
                matched |= Matches(name, identifier);
            }
        }

        if (entries is 0)
        {
            return "carries no subject alternative name";
        }

        if (entries is not 1)
        {
            return $"names more than one identifier in its subject alternative name, where only {identifier.Value} may appear";
        }

        return matched ? null : $"does not name {identifier.Value} in its subject alternative name";
    }

    /// <summary>Whether one GeneralName is the Identifier; a dNSName is compared case-insensitively (RFC 8737 §3).</summary>
    private static bool Matches(GeneralName name, Identifier identifier) => name.Kind switch
    {
        GeneralNameKind.DnsName => identifier.Type is IdentifierType.Dns
            && string.Equals(name.Value, identifier.Value, StringComparison.OrdinalIgnoreCase),
        GeneralNameKind.IpAddress => identifier.Type is IdentifierType.Ip
            && name.Value is not null
            && IPAddress.Parse(name.Value).Equals(IPAddress.Parse(identifier.Value)),
        _ => false,
    };

    /// <summary>What is wrong with the acmeIdentifier extension, as a predicate of the certificate, or null.</summary>
    private static string? JudgeAcmeIdentifier(X509Certificate2 certificate, ReadOnlySpan<byte> expectedDigest)
    {
        X509Extension? extension = certificate.Extensions[AcmeIdentifierOid];

        if (extension is null)
        {
            return $"carries no acmeIdentifier extension ({AcmeIdentifierOid})";
        }

        if (!extension.Critical)
        {
            return "does not mark its acmeIdentifier extension critical";
        }

        byte[] digest;

        try
        {
            AsnReader value = new(extension.RawData, AsnEncodingRules.DER);
            digest = value.ReadOctetString();
            value.ThrowIfNotEmpty();
        }
        catch (AsnContentException)
        {
            return "carries an acmeIdentifier extension that is not a single OCTET STRING";
        }

        return digest.Length == DigestLength && CryptographicOperations.FixedTimeEquals(digest, expectedDigest)
            ? null
            : "does not carry the digest of the Key Authorization for this Account and Challenge in its acmeIdentifier extension";
    }
}
