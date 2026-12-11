using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Orders;

namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>
/// What the Certification Authority issued, read for verification (ADR 0014) and arranged for
/// delivery: the certificate first, then its issuers up to but not including the root, as one PEM
/// chain with no blank line between certificates. When a root issued the certificate itself, a
/// single-tier PKI, the chain is the certificate and that root (ADR 0078).
/// </summary>
/// <remarks>
/// Above an intermediate the root is left out, because a client trusts it from its own store or
/// not at all. A root that issued directly is delivered, because a chain of the certificate alone
/// fails several clients after issuance; RFC 8555 §9.1 lets a trust anchor be omitted only when
/// the peers are known to have it. No alternate chain is offered, since an unresolvable alternate
/// link is fatal to at least one client.
/// </remarks>
public sealed class IssuedCertificate : IDisposable
{
    private readonly IReadOnlyList<X509Certificate2> _chain;

    private IssuedCertificate(X509Certificate2 certificate, IReadOnlyList<X509Certificate2> chain)
    {
        Certificate = certificate;
        _chain = chain;
    }

    /// <summary>The issued certificate itself, disposed with this object.</summary>
    public X509Certificate2 Certificate { get; }

    /// <summary>The serial number as the platform prints it: uppercase hex, no separators.</summary>
    public string SerialNumber => Certificate.SerialNumber;

    /// <summary>The SHA-256 of the certificate, uppercase hex: how the Issuance Record recognises it again.</summary>
    public string Thumbprint => ThumbprintOf(Certificate);

    /// <summary>The same thumbprint of any certificate, which is how one presented for revocation is looked up.</summary>
    public static string ThumbprintOf(X509Certificate2 certificate) => certificate.GetCertHashString(HashAlgorithmName.SHA256);

    /// <summary>
    /// The key identifier of the issuer, from the certificate's authority key identifier
    /// extension, uppercase hex — the coordinate a renewal information query names it by. Null
    /// when the Certification Authority did not include one.
    /// </summary>
    public string? IssuerKeyIdentifier => IssuerKeyIdentifierOf(Certificate);

    /// <summary>When the certificate expires, in UTC.</summary>
    public DateTime NotAfterUtc => Certificate.NotAfter.ToUniversalTime();

    /// <summary>
    /// The Template Revision the Certification Authority issued the certificate from, as the
    /// certificate's own Certificate Template Information extension states it: the major version of
    /// the template the Certification Authority used, which is what autoenrollment compares with the
    /// directory (ADR 0012). Null when the certificate carries no such extension, or when it cannot
    /// be decoded, names another template or states no major version, so that the caller falls back
    /// to what discovery holds.
    /// </summary>
    /// <param name="certificateTemplateOid">The OID of the template the certificate was requested under.</param>
    public int? TemplateRevisionOf(string certificateTemplateOid)
    {
        if (Certificate.Extensions[Oids.CertificateTemplateInformation] is not X509Extension extension)
        {
            return null;
        }

        // CertificateTemplateOID ::= SEQUENCE { templateID OBJECT IDENTIFIER,
        //   templateMajorVersion INTEGER (0..4294967295) OPTIONAL, templateMinorVersion ... OPTIONAL }
        try
        {
            AsnReader template = new AsnReader(extension.RawData, AsnEncodingRules.DER).ReadSequence();

            if (!string.Equals(template.ReadObjectIdentifier(), certificateTemplateOid, StringComparison.Ordinal) || !template.HasData)
            {
                return null;
            }

            return template.TryReadUInt32(out uint majorVersion) && majorVersion <= int.MaxValue ? (int)majorVersion : null;
        }
        catch (AsnContentException)
        {
            return null;
        }
    }

    /// <summary>
    /// The chain as delivered: the certificate, then each issuer whose subject names the previous
    /// certificate's issuer, stopping before a root, unless the root issued the certificate itself.
    /// </summary>
    public string PemChain => PemChainOf(_chain.Select(certificate => certificate.RawData));

    /// <summary>
    /// The Chain Certificates of the chain as delivered, the issuer of the certificate first: what
    /// the Issuance Record caches by thumbprint, in this order (ADR 0022).
    /// </summary>
    public IReadOnlyList<ChainCertificate> ChainCertificates =>
        [.. _chain.Skip(1).Select(certificate => ChainCertificate.Of(certificate.RawData))];

    /// <summary>
    /// DER-encoded certificates as one PEM chain in the order given, with no blank line between
    /// them: how a chain is delivered, whether it was just arranged or rebuilt from the cache.
    /// </summary>
    public static string PemChainOf(IEnumerable<byte[]> certificates) =>
        string.Join('\n', certificates.Select(certificate => PemEncoding.WriteString("CERTIFICATE", certificate))) + "\n";

    /// <summary>Reads the issued certificate and picks its issuers out of whatever the Certification Authority handed back.</summary>
    public static IssuedCertificate Load(byte[] certificate, IReadOnlyList<byte[]> chain)
    {
        X509Certificate2 leaf = DerCertificate.Load(certificate);
        List<X509Certificate2> candidates = [];

        try
        {
            foreach (byte[] candidate in chain)
            {
                candidates.Add(DerCertificate.Load(candidate));
            }
        }
        catch
        {
            // Stryker disable once Statement: disposing frees native memory early and changes no answer
            leaf.Dispose();
            // Stryker disable once Statement: disposing frees native memory early and changes no answer
            candidates.ForEach(candidate => candidate.Dispose());

            throw;
        }

        List<X509Certificate2> ordered = [leaf];
        HashSet<X509Certificate2> kept = new(ReferenceEqualityComparer.Instance) { leaf };
        X509Certificate2 current = leaf;

        // Each step looks for the issuer of the last certificate added. A certificate is added at
        // most once, so a chain the CA mis-built cannot loop.
        while (true)
        {
            List<X509Certificate2> issuers = [.. candidates.Where(candidate =>
                !ordered.Any(added => added.RawData.AsSpan().SequenceEqual(candidate.RawData))
                && IsIssuerOf(candidate, current))];

            // After a root renewed its key, the certificate linking the new key to the old one
            // bears the root's name and the new key as well: the root is the one that signed itself.
            X509Certificate2? issuer = issuers.FirstOrDefault(CertificationAuthorityCertificate.IsSelfSigned) ?? issuers.FirstOrDefault();

            if (issuer is null)
            {
                break;
            }

            if (IsSelfIssued(issuer))
            {
                // The top of the chain. A root is delivered only when it issued the certificate
                // itself, a single-tier PKI; above an intermediate it is left out, and a
                // self-issued certificate that did not sign itself is no root and never delivered.
                if (current == leaf && CertificationAuthorityCertificate.IsSelfSigned(issuer))
                {
                    ordered.Add(issuer);
                    kept.Add(issuer);
                }

                break;
            }

            ordered.Add(issuer);
            kept.Add(issuer);
            current = issuer;
        }

        // Stryker disable once Block: disposing frees native memory early and changes no answer
        foreach (X509Certificate2 candidate in candidates)
        {
            if (!kept.Contains(candidate))
            {
                // Stryker disable once Statement: disposing frees native memory early and changes no answer
                candidate.Dispose();
            }
        }

        return new IssuedCertificate(leaf, ordered);
    }

    /// <summary>
    /// Checks the certificate against what was asked for: its subject alternative names against
    /// the Order's Identifiers, its common name by the CSR's rule (<see cref="CommonNames"/>), its
    /// public key against the CSR's, that it is not a CA certificate,
    /// and its serial number and authority key identifier against what an Issuance Record holds
    /// (ADR 0014). Returns what is wrong, or null.
    /// </summary>
    public string? Verify(CertificateSigningRequest request, IReadOnlySet<Identifier> identifiers)
    {
        if (SubjectAlternativeNames.TryRead(Certificate.Extensions, out IReadOnlySet<Identifier> names) is string fault)
        {
            return "its " + fault;
        }

        if (!names.SetEquals(identifiers))
        {
            return $"its subject alternative names are {Identifier.Describe(names, "none")} " +
                $"but the Order is for {Identifier.Describe(identifiers, "none")}";
        }

        // The CSR's common name was checked before submission, but the Certification Authority
        // writes the subject: a policy module, or a template that builds it from the directory, can
        // put a name there that no Challenge proved.
        string? commonNameFault = CommonNames.Check(Certificate.SubjectName, identifiers, out string commonName) switch
        {
            CommonNameFault.None => null,
            CommonNameFault.MalformedSubject => "its subject is not a well-formed distinguished name",
            CommonNameFault.MultiValuedComponent => "its subject has a multi-valued component, whose common name cannot be read",
            CommonNameFault.NotAString => "its common name is not a string",
            CommonNameFault.Several => "its subject has more than one common name",
            _ => $"its common name '{ProblemDetail.Echo(commonName)}' is not among the Order's Identifiers",
        };

        if (commonNameFault is not null)
        {
            return commonNameFault;
        }

        if (!request.IsFor(Certificate.PublicKey.ExportSubjectPublicKeyInfo()))
        {
            return "its public key is not the key in the CSR";
        }

        if (BasicConstraintsFault() is string basicConstraintsFault)
        {
            return basicConstraintsFault;
        }

        // Both are recorded as hex, two characters an octet. A Certification Authority issuing
        // anything longer is misconfigured, and the record of the certificate could not be saved.
        int serialNumberOctets = SerialNumber.Length / 2;

        if (serialNumberOctets > IssuanceRecord.MaximumSerialNumberOctets)
        {
            return $"its serial number is {serialNumberOctets} octets long, more than the " +
                $"{IssuanceRecord.MaximumSerialNumberOctets} RFC 5280 allows";
        }

        if (!KeyIdentifiers.TryReadAuthorityKeyIdentifier(Certificate.Extensions, out string? issuerKeyIdentifier))
        {
            // The Issuance Record and renewal information name the certificate by this coordinate,
            // which cannot be told.
            return "its authority key identifier extension is not valid DER";
        }

        int keyIdentifierOctets = (issuerKeyIdentifier?.Length ?? 0) / 2;

        if (keyIdentifierOctets > IssuanceRecord.MaximumKeyIdentifierOctets)
        {
            return $"its authority key identifier is {keyIdentifierOctets} octets long, more than the " +
                $"{IssuanceRecord.MaximumKeyIdentifierOctets} this ACME Server records";
        }

        return null;
    }

    /// <summary>
    /// Whether the certificate's basic constraints say it is a CA certificate, which no ACME client
    /// can be issued (ADR 0014). A basic constraints extension with cA FALSE, or none, passes; one
    /// that cannot be decoded fails, since whether it makes a CA certificate cannot be told. Only
    /// this mechanism is checked: the key usages and application policies are the template's and
    /// the policy module's to shape (ADR 0003).
    /// </summary>
    private string? BasicConstraintsFault()
    {
        try
        {
            return Certificate.Extensions
                .OfType<X509BasicConstraintsExtension>()
                .Any(extension => extension.CertificateAuthority)
                ? "its basic constraints make it a CA certificate"
                : null;
        }
        catch (CryptographicException)
        {
            // The extension is decoded on first access, and the platform reports a malformed one this way.
            return "its basic constraints extension is not valid DER";
        }
    }

    /// <summary>Disposes the certificate and the issuers kept for its chain.</summary>
    public void Dispose()
    {
        foreach (X509Certificate2 certificate in _chain)
        {
            certificate.Dispose();
        }
    }

    /// <summary>
    /// Whether the candidate issued the subject: its subject is the subject's issuer, and — after a
    /// Certification Authority renewed its key, when two certificates share that name — its key
    /// identifier is the one the subject names.
    /// </summary>
    private static bool IsIssuerOf(X509Certificate2 candidate, X509Certificate2 subject)
    {
        if (!candidate.SubjectName.RawData.AsSpan().SequenceEqual(subject.IssuerName.RawData))
        {
            return false;
        }

        string? authorityKeyIdentifier = IssuerKeyIdentifierOf(subject);

        return authorityKeyIdentifier is null
            || string.Equals(authorityKeyIdentifier, SubjectKeyIdentifierOf(candidate), StringComparison.Ordinal);
    }

    /// <summary>
    /// Whether the certificate names itself as its issuer: a root, or a certificate linking a
    /// root's keys, which only the signature tells apart
    /// (<see cref="CertificationAuthorityCertificate.IsSelfSigned(X509Certificate2)"/>).
    /// </summary>
    private static bool IsSelfIssued(X509Certificate2 certificate) =>
        certificate.SubjectName.RawData.AsSpan().SequenceEqual(certificate.IssuerName.RawData);

    /// <summary>
    /// The key identifier of a certificate's issuer, from its authority key identifier extension,
    /// uppercase hex; null when the certificate carries none, or one that is not valid DER. What an
    /// Issuance Record and a refused revocation record the issuer by.
    /// </summary>
    public static string? IssuerKeyIdentifierOf(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);

        // Read by the Domain, not through the platform's extension, which throws on a malformed
        // one: a client can present any certificate for revocation, and the refusal names this.
        KeyIdentifiers.TryReadAuthorityKeyIdentifier(certificate.Extensions, out string? keyIdentifier);

        return keyIdentifier;
    }

    /// <summary>
    /// The certificate's own key identifier, uppercase hex; null when it carries none, or one that
    /// cannot be read, so that which key it holds cannot be told from it.
    /// </summary>
    private static string? SubjectKeyIdentifierOf(X509Certificate2 certificate)
    {
        KeyIdentifiers.TryReadSubjectKeyIdentifier(certificate.Extensions, out string? keyIdentifier);

        return keyIdentifier;
    }
}
