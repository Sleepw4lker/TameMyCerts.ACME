using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Ports;

namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>
/// The client's CSR as the ACME Server reads it: the bytes it forwards untouched (ADR 0001), the
/// names it asks for, the key it is for, and the extended key usages it asks for.
/// </summary>
/// <remarks>
/// <para>
/// The names are the subject alternative names. RFC 8555 §7.4 also lets a DNS Identifier appear
/// only in the common name, but an Offline Template copies the CSR into the certificate
/// as it is, so a CSR naming an Identifier only there would be issued without it in the subject
/// alternative names and fail verification (ADR 0014) after the fact. It is refused up front
/// instead, with a detail saying what to change. A CSR with no subject and no common name is fine:
/// certbot produces exactly those, and ADCS accepts them. A common name of zero length counts as
/// none: simple-acme writes one for an Order of IP Identifiers only, and ADCS leaves it out of the
/// certificate it issues. RFC 5280 gives a common name at least one character, so the request is
/// malformed, but the certificate is not. A common name of white space is a value, and refused.
/// </para>
/// <para>
/// The key's shape is read before the signature is verified, so that a key this host cannot
/// verify a signature for — ML-DSA without post-quantum support in CNG — is refused with a reason
/// rather than with whatever the platform throws. The key is then checked to be a real key of its
/// algorithm, and the signature verified, which is the proof of possession of the key the
/// certificate will be for. An RSA key is held to the rule every RSA key the ACME Server accepts is
/// held to: with a public exponent of 1, anyone could make the signature from public data, and the
/// proof of possession would prove nothing. Once the signature verifies, an RSA key's modulus is
/// held to the same weakness checks as an Account key's (<see cref="RsaModulusWeakness"/>): a key
/// anyone can factor would be certified by AD CS, which has no such check, and no Certificate
/// Template setting can express one.
/// </para>
/// <para>
/// The extended key usages come from the extension request. An Enterprise CA replaces them with
/// the Certificate Template's own, so they never reach the certificate: they are read only to
/// choose a template that offers what the client asked for (ADR 0050).
/// </para>
/// </remarks>
public sealed class CertificateSigningRequest
{
    private const string NameValuePairOid = "1.3.6.1.4.1.311.13.2.1";
    private const string MicrosoftCertificateExtensionsOid = "1.3.6.1.4.1.311.2.1.14";
    private const string CertificateTemplateNameOid = "1.3.6.1.4.1.311.20.2";
    private const string SecurityIdentifierOid = "1.3.6.1.4.1.311.25.2";
    private const string ExtensionRequestOid = "1.2.840.113549.1.9.14";

    /// <summary>
    /// The PKCS#10 attributes a CSR may carry (ADR 0087): what every measured ACME client sends, the
    /// extension request and nothing else (lab, Nightly Run 4850: certbot, lego, dehydrated, acme.sh,
    /// Posh-ACME, simple-acme and cert-manager), and what Windows' enrollment API adds (CertEnroll and
    /// certreq: client information, CSP information, operating system version), so that a CSR built
    /// with the Windows API keeps working. Those three are a record the Certification Authority keeps,
    /// not an instruction it follows. Every other attribute is refused.
    /// </summary>
    private static readonly HashSet<string> s_acceptedAttributes =
    [
        // What every measured ACME client sends.
        ExtensionRequestOid,

        // What Windows' enrollment API adds.
        "1.3.6.1.4.1.311.21.20",
        "1.3.6.1.4.1.311.13.2.2",
        "1.3.6.1.4.1.311.13.2.3",
    ];

    private CertificateSigningRequest(
        byte[] bytes,
        IReadOnlySet<Identifier> identifiers,
        IReadOnlyList<Identifier> identifiersInOrder,
        byte[] subjectPublicKeyInfo,
        KeyShape key,
        IReadOnlySet<string> requestedExtendedKeyUsages,
        IReadOnlyList<string> requestAttributes)
    {
        Bytes = bytes;
        RequestAttributes = requestAttributes;
        Identifiers = identifiers;
        IdentifiersInOrder = identifiersInOrder;
        SubjectPublicKeyInfo = subjectPublicKeyInfo;
        Key = key;
        RequestedExtendedKeyUsages = requestedExtendedKeyUsages;
        Hash = Convert.ToHexStringLower(SHA256.HashData(bytes));
    }

    /// <summary>The DER encoding as the client sent it, which is what the Certification Authority gets.</summary>
    public byte[] Bytes { get; }

    /// <summary>The SHA-256 of <see cref="Bytes"/>, lowercase hex: what the submission intent records.</summary>
    public string Hash { get; }

    /// <summary>The names the CSR asks to have certified, canonical, from its subject alternative names.</summary>
    public IReadOnlySet<Identifier> Identifiers { get; }

    /// <summary>
    /// The same names in the order the CSR first carries them, each once: the order a problem
    /// detail names them in.
    /// </summary>
    public IReadOnlyList<Identifier> IdentifiersInOrder { get; }

    /// <summary>The key the certificate will be for, as a DER SubjectPublicKeyInfo.</summary>
    public byte[] SubjectPublicKeyInfo { get; }

    /// <summary>The kind of key the certificate will be for: what a Certificate Template is matched against.</summary>
    public KeyShape Key { get; }

    /// <summary>
    /// The extended key usages the CSR asks for, as object identifiers. Empty when it carries no
    /// such extension, which is what every target client sends by default.
    /// </summary>
    public IReadOnlySet<string> RequestedExtendedKeyUsages { get; }

    /// <summary>
    /// The object identifiers of the PKCS#10 attributes the CSR carries, in the order it carries them;
    /// never their values. Only accepted attributes get this far (ADR 0087). What the Diagnostic Log
    /// records at finalization, so that the lab sees when a client starts sending another.
    /// </summary>
    public IReadOnlyList<string> RequestAttributes { get; }

    /// <summary>
    /// Whether the CSR is for the given key, given as a SubjectPublicKeyInfo and compared as a key,
    /// not as an encoding (see <see cref="PublicKeyValue"/>): what forbids a CSR for the Account key.
    /// </summary>
    public bool IsFor(byte[] subjectPublicKeyInfo) => PublicKeyValue.AreSame(SubjectPublicKeyInfo, subjectPublicKeyInfo);

    /// <summary>Reads a CSR, or says what is wrong with it in words for the client's user.</summary>
    /// <param name="bytes">The DER encoding as the client sent it.</param>
    /// <param name="support">What this host can verify, which decides whether the signature can be checked at all.</param>
    public static CertificateSigningRequestParseResult Parse(byte[] bytes, IKeyAlgorithmSupport support)
    {
        // Read once without verifying, to learn what key it is for: the shape is read from the
        // encoding, so it is known even for a key this host cannot verify a signature with.
        CertificateRequest? request = Load(bytes, CertificateRequestLoadOptions.SkipSignatureValidation, out string? fault, out Exception? cause);

        if (request is null)
        {
            return CertificateSigningRequestParseResult.Rejected(fault!, cause);
        }

        // Loading does not decode the key itself, so an RSA key whose RSAPublicKey is not DER is
        // first found here. The SubjectPublicKeyInfo around it was decoded by the load.
        KeyShape key;

        try
        {
            key = KeyShape.Of(request.PublicKey.ExportSubjectPublicKeyInfo());
        }
        catch (AsnContentException)
        {
            return CertificateSigningRequestParseResult.Rejected("The CSR's public key is not a well-formed key of its algorithm.");
        }

        if (key.Algorithm is not KeyAlgorithm algorithm)
        {
            return CertificateSigningRequestParseResult.Rejected(
                $"The CSR's key is {key.Describe()}. Use an RSA, ECDSA P-256, P-384 or P-521, or ML-DSA key.");
        }

        if (!support.CanVerify(algorithm))
        {
            return CertificateSigningRequestParseResult.Rejected(
                $"The CSR's key is {key.Describe()}, and this host cannot verify its signature: Windows Server 2025 at " +
                "current patch level is required for ML-DSA. No profile is offered for such keys here.");
        }

        if (KeyFault(request.PublicKey, algorithm) is string keyFault)
        {
            return CertificateSigningRequestParseResult.Rejected("The CSR's public key is not a well-formed key of its algorithm. " + keyFault);
        }

        // The hash algorithm names what a re-signing would use and plays no part in reading.
        // Extensions are read from the untrusted request only to be compared, never copied.
        request = Load(bytes, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions, out fault, out cause);

        if (request is null)
        {
            return CertificateSigningRequestParseResult.Rejected(fault!, cause);
        }

        // Only after the signature: the refusal then speaks to the key's holder.
        if (algorithm is KeyAlgorithm.Rsa
            && RsaModulusWeakness.Find(RsaPublicKeyRule.Read(request.PublicKey.EncodedKeyValue.RawData).Modulus) is { } weakness)
        {
            return CertificateSigningRequestParseResult.Rejected($"The modulus of the CSR's RSA key {weakness}; generate a new key.");
        }

        string[] attributes = RequestAttributesOf(bytes);

        if (ForwardedInstructionFault(request, attributes) is string instructionFault)
        {
            return CertificateSigningRequestParseResult.Rejected(instructionFault);
        }

        if (SubjectAlternativeNames.TryRead(request.CertificateExtensions, out IReadOnlySet<Identifier> identifiers, out IReadOnlyList<Identifier> identifiersInOrder) is string namesFault)
        {
            return CertificateSigningRequestParseResult.Rejected("The CSR's " + namesFault + ".");
        }

        // The rule the issued certificate is held to as well (ADR 0014), applied before submission so
        // that a subject the Certification Authority would copy is refused with advice instead. A
        // component with several attributes is copied like any other, and no client sends one;
        // refusing it is simpler than reading it. A common name that is not a string is refused like
        // any name not among them.
        string? subjectFault = CommonNames.Check(request.SubjectName, identifiers, out string commonName) switch
        {
            CommonNameFault.None => null,
            CommonNameFault.MalformedSubject => "The CSR's subject is not a well-formed distinguished name.",
            CommonNameFault.MultiValuedComponent =>
                "The CSR's subject has a multi-valued component, which this ACME Server does not accept. " +
                "Use one attribute per component.",
            CommonNameFault.Several =>
                "The CSR's subject has more than one common name, which this ACME Server does not accept. " +
                "Give at most one, repeating one of the subject alternative names.",
            _ =>
                $"The CSR's common name '{ProblemDetail.Echo(commonName)}' is not among its subject alternative names. " +
                "Every name must be a subject alternative name; the common name may repeat one of them or be left out.",
        };

        if (subjectFault is not null)
        {
            return CertificateSigningRequestParseResult.Rejected(subjectFault);
        }

        if (ExtendedKeyUsages.Read(request.CertificateExtensions) is not IReadOnlySet<string> extendedKeyUsages)
        {
            return CertificateSigningRequestParseResult.Rejected("The CSR's extended key usage extension is not valid DER.");
        }

        return CertificateSigningRequestParseResult.Valid(new CertificateSigningRequest(
            bytes,
            identifiers,
            identifiersInOrder,
            request.PublicKey.ExportSubjectPublicKeyInfo(),
            key,
            extendedKeyUsages,
            attributes));
    }

    /// <summary>
    /// Loads the request, or says why it cannot be loaded. The platform throws
    /// <see cref="NotSupportedException"/> when the signature algorithm is one it has no mapping
    /// for; that is the client's CSR, not a defect here, so it is answered like any unreadable CSR.
    /// Nothing wider is caught, so a real defect stays a server error.
    /// </summary>
    private static CertificateRequest? Load(byte[] bytes, CertificateRequestLoadOptions options, out string? fault, out Exception? cause)
    {
        cause = null;

        try
        {
            fault = null;

            return CertificateRequest.LoadSigningRequest(bytes, HashAlgorithmName.SHA256, options);
        }
        catch (CryptographicException exception)
        {
            // The platform's words go to the Diagnostic Log with the exception, not to the client (ADR 0086).
            fault = "The CSR could not be read, or its signature does not verify.";
            cause = exception;
        }
        catch (NotSupportedException)
        {
            fault = $"The CSR is signed with an algorithm the ACME Server cannot verify ({SignatureAlgorithmOf(bytes)}); " +
                "sign it with SHA-256 or stronger and RSA PKCS#1 v1.5, RSA-PSS or ECDSA.";
        }

        return null;
    }

    /// <summary>
    /// What makes the key no real key of its algorithm, worded for the client, or null when it is
    /// one. Checked before the signature, because the platform verifies a signature with an RSA key
    /// whose exponent is 1, and answers a point that is not on its curve as an unsupported
    /// algorithm, which would tell the client to sign with the algorithm it signed with.
    /// </summary>
    private static string? KeyFault(PublicKey publicKey, KeyAlgorithm algorithm)
    {
        if (algorithm is KeyAlgorithm.Rsa)
        {
            // KeyShape has read the same RSAPublicKey, so it is DER.
            (BigInteger modulus, BigInteger exponent) = RsaPublicKeyRule.Read(publicKey.EncodedKeyValue.RawData);

            return RsaPublicKeyRule.Fault(modulus, exponent, RsaPublicKeyRule.MinimumCertificateExponent);
        }

        if (algorithm is KeyAlgorithm.EcdsaP256 or KeyAlgorithm.EcdsaP384 or KeyAlgorithm.EcdsaP521)
        {
            // CNG reports a point off the curve, or of the wrong length, as an unsupported curve,
            // and refuses a compressed point and the point at infinity as no key: all the same here.
            try
            {
                using ECDsa? _ = publicKey.GetECDsaPublicKey();
            }
            catch (Exception exception) when (exception is CryptographicException or PlatformNotSupportedException)
            {
                return "Its point must be an uncompressed point on its curve.";
            }
        }

        return null;
    }

    /// <summary>
    /// The object identifiers of the attributes in the CSR's CertificationRequestInfo (RFC 2986 §4.1).
    /// The platform has loaded the encoding as DER by the time this is called, attributes included, so
    /// their structure is sound; their order within the SET OF is not checked, since it is only recorded.
    /// </summary>
    private static string[] RequestAttributesOf(byte[] bytes)
    {
        AsnReader info = new AsnReader(bytes, AsnEncodingRules.DER).ReadSequence().ReadSequence();
        info.ReadInteger();
        info.ReadEncodedValue();
        info.ReadEncodedValue();
        // Stryker disable once Boolean: the platform has already refused attributes out of DER order, so checking it again changes nothing
        AsnReader attributes = info.ReadSetOf(skipSortOrderValidation: true, new Asn1Tag(TagClass.ContextSpecific, 0));
        List<string> found = [];

        while (attributes.HasData)
        {
            found.Add(attributes.ReadSequence().ReadObjectIdentifier());
        }

        return [.. found];
    }

    /// <summary>
    /// The object identifier of the CSR's signature algorithm. The encoding has already been read
    /// successfully by the time this is called, so its outer structure is known to be sound.
    /// </summary>
    private static string SignatureAlgorithmOf(byte[] bytes)
    {
        AsnReader request = new AsnReader(bytes, AsnEncodingRules.DER).ReadSequence();
        request.ReadEncodedValue();

        return request.ReadSequence().ReadObjectIdentifier();
    }

    /// <summary>
    /// What in the CSR would instruct the Certification Authority, or null when nothing does. The CSR
    /// is forwarded untouched (ADR 0001), so whatever it carries reaches the CA: a name-value pair
    /// attribute is read as a request attribute exactly like the ones the submission itself sends, and
    /// a template extension names the Certificate Template, and extensions in the Microsoft attribute
    /// szOID_CERT_EXTENSIONS reach the CA without any of the checks here seeing them, and the security
    /// identifier extension names an account the certificate would be mapped to. Of the attributes,
    /// only those of <see cref="s_acceptedAttributes"/> are accepted (ADR 0087): the renewal certificate
    /// attribute and any attribute nobody has measured are refused. The two kinds above keep a message
    /// of their own.
    /// </summary>
    /// <param name="request">The request as the platform loaded it.</param>
    /// <param name="attributes">The object identifiers of its attributes, read from the CertificationRequestInfo.</param>
    private static string? ForwardedInstructionFault(CertificateRequest request, string[] attributes)
    {
        // A certificate carries each extension at most once (RFC 5280 §4.2), and a CSR that names one
        // twice leaves it open which copy this ACME Server and the Certification Authority each read.
        // A second extension request attribute, or an attribute with two values, never gets here: the
        // platform refuses it when loading, and this relies on that (a unit test pins it).
        if (request.CertificateExtensions.GroupBy(extension => extension.Oid!.Value).FirstOrDefault(group => group.Count() > 1) is { } repeated)
        {
            return $"The CSR asks for the extension {ProblemDetail.Echo(repeated.Key!)} more than once; a certificate carries each extension at most once. " +
                "Request each extension once.";
        }

        if (attributes.Contains(NameValuePairOid))
        {
            return "The CSR carries request attributes (name-value pairs), which this ACME Server does not forward: " +
                "the Certification Authority would read them as instructions. Remove them; the profile decides what is issued.";
        }

        // The platform reads extensions from the PKCS#9 extension request alone, so extensions in this
        // attribute would pass every check above and below unseen; it is refused, not decoded.
        if (attributes.Contains(MicrosoftCertificateExtensionsOid))
        {
            return $"The CSR carries certificate extensions in the Microsoft attribute {MicrosoftCertificateExtensionsOid} (szOID_CERT_EXTENSIONS), " +
                "which this ACME Server cannot check and does not forward. " +
                "Put the extensions in the PKCS#9 extension request attribute (1.2.840.113549.1.9.14) instead.";
        }

        // The allowlist (ADR 0087). Any other attribute would reach the Certification Authority
        // unexamined, and what it makes of one is its policy module's business, not the profile's.
        if (attributes.FirstOrDefault(attribute => !s_acceptedAttributes.Contains(attribute)) is string other)
        {
            return $"The CSR carries the request attribute {ProblemDetail.Echo(other)}, which this ACME Server does not forward. " +
                $"Remove it; the profile decides what is issued. Of the attributes, only the extension request ({ExtensionRequestOid}) " +
                "and those Windows' enrollment API adds are accepted.";
        }

        if (request.CertificateExtensions.Any(extension => extension.Oid!.Value is Oids.CertificateTemplateInformation or CertificateTemplateNameOid))
        {
            return "The CSR carries an extension that names how the Certification Authority issues the certificate, which this ACME Server does not forward. " +
                "Remove it; the profile decides that.";
        }

        // The Certification Authority copies this extension from the request into the certificate, and
        // under strong certificate mapping a domain controller maps the certificate to the account it
        // names. No Challenge proves an account, just as none proves a user principal name.
        if (request.CertificateExtensions.Any(extension => extension.Oid!.Value is SecurityIdentifierOid))
        {
            return $"The CSR carries the security identifier extension {SecurityIdentifierOid} (szOID_NTDS_CA_SECURITY_EXT), which this ACME Server does not forward: " +
                "it names an account, and control of an account is nothing a Challenge proves. Remove it; only DNS names and IP addresses can be certified.";
        }

        return null;
    }
}
