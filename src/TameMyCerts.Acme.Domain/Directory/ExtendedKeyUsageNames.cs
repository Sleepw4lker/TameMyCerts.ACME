using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Domain.Directory;

/// <summary>An extended key usage as a person reads it: its OID, and the name it goes by when one is known.</summary>
/// <param name="Oid">The object identifier, which is what a certificate and the Readiness Report carry.</param>
/// <param name="Name">The English name, or null when none is known and the OID stands alone.</param>
public sealed record ExtendedKeyUsage(string Oid, string? Name)
{
    /// <summary>The name, or the OID when there is no name: what a sentence or a log line says.</summary>
    public string Text => Name ?? Oid;
}

/// <summary>
/// The names the ACME Server's pages and logs give extended key usages: a built-in English table
/// of the usages the RFCs and Windows define, then the custom Application Policies of the forest.
/// </summary>
/// <remarks>
/// <para>
/// Deliberately not <c>Oid.FriendlyName</c> or CryptoAPI: those answer in the operating system's
/// language and make Active Directory queries of their own. A built-in name always wins over a
/// custom one, so that an Application Policy in the directory cannot rename Server Authentication.
/// A usage with neither shows its OID alone.
/// </para>
/// <para>
/// Sources of the built-in table: RFC 5280 section 4.2.1.12 (the PKIX usages under
/// 1.3.6.1.5.5.7.3, and anyExtendedKeyUsage), RFC 4334 (EAP over PPP and over LAN), RFC 4945 (IP
/// security IKE, its id-kp-ipsecIKE), RFC 6187 (Secure Shell), RFC 4556 (PKINIT: client
/// authentication and the KDC's), the IANA registry "SMI Security for PKIX Extended Key Purpose",
/// and Microsoft's object identifier references (the szOID_KP_*, szOID_PKIX_KP_* and
/// szOID_IPSEC_KP_IKE_INTERMEDIATE constants of wincrypt.h and the "Object Identifiers (OIDs) for
/// the Windows PKI" documentation) for the 1.3.6.1.4.1.311 usages and for IP security IKE
/// intermediate, 1.3.6.1.5.5.8.2.2, the usage the IPSec templates of Windows carry (MS-CRTD).
/// </para>
/// <para>
/// A usage Windows names goes by the name the Certificate Templates console and certutil give it.
/// One Windows does not name goes by its identifier in the IANA registry, spelled out in words the
/// way its neighbours are: id-kp-ipsecIKE is IP security IKE, beside Windows' IP security end
/// system, and is not IP security IKE intermediate, which is Windows' name for the other OID.
/// </para>
/// </remarks>
public sealed class ExtendedKeyUsageNames
{
    /// <summary>The OID of Server Authentication, the usage a request that asks for none is taken to ask for.</summary>
    public const string ServerAuthentication = "1.3.6.1.5.5.7.3.1";

    /// <summary>The OID of Client Authentication.</summary>
    public const string ClientAuthentication = "1.3.6.1.5.5.7.3.2";

    private static readonly Dictionary<string, string> s_wellKnown = new(StringComparer.Ordinal)
    {
        // RFC 5280 section 4.2.1.12 and the IANA PKIX registry.
        { Servability.AnyExtendedKeyUsage, "Any Purpose" },
        { ServerAuthentication, "Server Authentication" },
        { ClientAuthentication, "Client Authentication" },
        { "1.3.6.1.5.5.7.3.3", "Code Signing" },
        { "1.3.6.1.5.5.7.3.4", "Secure Email" },
        { "1.3.6.1.5.5.7.3.5", "IP security end system" },
        { "1.3.6.1.5.5.7.3.6", "IP security tunnel termination" },
        { "1.3.6.1.5.5.7.3.7", "IP security user" },
        { "1.3.6.1.5.5.7.3.8", "Time Stamping" },
        { "1.3.6.1.5.5.7.3.9", "OCSP Signing" },
        // RFC 4334, RFC 4945, RFC 6187.
        { "1.3.6.1.5.5.7.3.13", "EAP over PPP" },
        { "1.3.6.1.5.5.7.3.14", "EAP over LAN" },
        { "1.3.6.1.5.5.7.3.17", "IP security IKE" },
        { "1.3.6.1.5.5.7.3.21", "Secure Shell client" },
        { "1.3.6.1.5.5.7.3.22", "Secure Shell server" },
        // RFC 4556.
        { "1.3.6.1.5.2.3.4", "PKINIT Client Authentication" },
        { "1.3.6.1.5.2.3.5", "KDC Authentication" },
        // Microsoft object identifier references.
        { "1.3.6.1.5.5.8.2.2", "IP security IKE intermediate" },
        { "1.3.6.1.4.1.311.20.2.2", "Smart Card Logon" },
        { RequestAgentCertificateSelection.CertificateRequestAgentPolicy, "Certificate Request Agent" },
        { "1.3.6.1.4.1.311.10.3.12", "Document Signing" },
        { "1.3.6.1.4.1.311.10.3.4", "Encrypting File System" },
        { "1.3.6.1.4.1.311.10.3.4.1", "File Recovery" },
        { "1.3.6.1.4.1.311.10.3.1", "Microsoft Trust List Signing" },
        { "1.3.6.1.4.1.311.10.3.2", "Microsoft Time Stamping" },
        { "1.3.6.1.4.1.311.10.3.9", "Root List Signer" },
        { "1.3.6.1.4.1.311.10.3.10", "Qualified Subordination" },
        { "1.3.6.1.4.1.311.10.3.11", "Key Recovery" },
        { "1.3.6.1.4.1.311.10.3.13", "Lifetime Signing" },
        { "1.3.6.1.4.1.311.21.5", "Private Key Archival" },
        { "1.3.6.1.4.1.311.21.6", "Key Recovery Agent" },
        { "1.3.6.1.4.1.311.21.19", "Directory Service Email Replication" },
    };

    private readonly IReadOnlyDictionary<string, string> _applicationPolicies;

    /// <summary>Names the built-in usages only.</summary>
    public static ExtendedKeyUsageNames BuiltIn { get; } = new(new Dictionary<string, string>());

    /// <summary>Names the built-in usages and these custom Application Policies, by OID.</summary>
    /// <param name="applicationPolicies">The <c>displayName</c> of each Application Policy the forest defines, by OID.</param>
    public ExtendedKeyUsageNames(IReadOnlyDictionary<string, string> applicationPolicies)
    {
        ArgumentNullException.ThrowIfNull(applicationPolicies);

        _applicationPolicies = applicationPolicies;
    }

    /// <summary>The built-in English names, by OID.</summary>
    public static IReadOnlyDictionary<string, string> WellKnown => s_wellKnown;

    /// <summary>The usage with the name this table gives its OID, if any.</summary>
    public ExtendedKeyUsage Resolve(string oid) =>
        new(oid, s_wellKnown.GetValueOrDefault(oid) ?? _applicationPolicies.GetValueOrDefault(oid));
}
