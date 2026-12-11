namespace TameMyCerts.Acme.Server.Tests.Harness;

/// <summary>
/// A Certificate Template for the harness to put in the catalog. Servable unless a test says
/// otherwise, so that a test naming a defect names only the one it is about: a schema version 4
/// template for ECDSA P-256 keys with the server authentication usage, as the AD CS console makes
/// one for a web server.
/// </summary>
public sealed record CertificateTemplateSpec(string Name)
{
    /// <summary>The extended key usage of a server certificate, which the default template offers.</summary>
    public const string ServerAuthentication = "1.3.6.1.5.5.7.3.1";

    /// <summary>The extended key usage of a client certificate.</summary>
    public const string ClientAuthentication = "1.3.6.1.5.5.7.3.2";

    /// <summary>
    /// The <c>msPKI-Cert-Template-OID</c>: one of its own per name unless a test says otherwise.
    /// </summary>
    public string Oid { get; init; } = TestOids.For(Name);

    /// <summary>The <c>displayName</c>: what the Profile is described by. The console copies the cn unless told otherwise.</summary>
    public string DisplayName { get; init; } = Name;

    public bool EnrollPermitted { get; init; } = true;

    public bool IsOfflineTemplate { get; init; } = true;

    public bool RequiresManagerApproval { get; init; }

    /// <summary>The Template Revision: the major version, which an Issuance Record records.</summary>
    public int MajorRevision { get; init; } = 100;

    /// <summary>The <c>pKIOverlapPeriod</c>: the console's default of six weeks unless a test says otherwise; null leaves the attribute out.</summary>
    public TimeSpan? OverlapPeriod { get; init; } = TimeSpan.FromDays(42);

    /// <summary>The <c>pKIExpirationPeriod</c>: one year unless a test says otherwise; null leaves the attribute out.</summary>
    public TimeSpan? ExpirationPeriod { get; init; } = TimeSpan.FromDays(365);

    /// <summary>
    /// The <c>msPKI-Template-Schema-Version</c>: 4 unless a test says otherwise, because only
    /// version 3 and later are served (ADR 0052) and almost no test is about that.
    /// </summary>
    public int SchemaVersion { get; init; } = 4;

    /// <summary>The <c>msPKI-RA-Signature</c>: how many authorized signatures the issuance requirements demand.</summary>
    public int RequestAgentSignatureCount { get; init; }

    /// <summary>The <c>msPKI-Private-Key-Flag</c>, which carries the legacy provider bit.</summary>
    public int PrivateKeyFlags { get; init; }

    /// <summary>The <c>flags</c> attribute, which carries the CA template bits. A plain end-entity template unless a test says otherwise.</summary>
    public int Flags { get; init; }

    /// <summary>
    /// The raw values of <c>msPKI-RA-Application-Policies</c>, in whichever syntax the schema
    /// version implies, when a test is about the policies a signature must carry. Null lets the
    /// harness write the property set the console would, naming <see cref="KeyAlgorithm"/>.
    /// </summary>
    public IReadOnlyList<string>? RequestAgentApplicationPolicies { get; init; }

    /// <summary>
    /// The values of <c>msPKI-RA-Policies</c>: the issuance policies a signing certificate must
    /// carry. None unless a test is about them.
    /// </summary>
    public IReadOnlyList<string> RequestAgentIssuancePolicies { get; init; } = [];

    /// <summary>
    /// The key algorithm the template states, as the console writes it into the property set:
    /// <c>RSA</c>, <c>ECDSA_P256</c>, <c>ML-DSA:65</c> and so on. Null states none.
    /// </summary>
    public string? KeyAlgorithm { get; init; } = "ECDSA_P256";

    /// <summary>The <c>msPKI-Minimal-Key-Size</c>, which only an RSA template is judged by.</summary>
    public int MinimumKeySize { get; init; } = 256;

    /// <summary>The <c>pKIExtendedKeyUsage</c>: what the issued certificate is for.</summary>
    public IReadOnlyList<string> ExtendedKeyUsages { get; init; } = [ServerAuthentication];

    /// <summary>The <c>msPKI-Supersede-Templates</c>: the names of the templates this one replaces. None unless a test says otherwise.</summary>
    public IReadOnlyList<string> SupersededTemplates { get; init; } = [];

    /// <summary>A template for RSA keys of at least 2048 bits, which several target clients generate by default.</summary>
    public CertificateTemplateSpec ForRsa() => this with { KeyAlgorithm = "RSA", MinimumKeySize = 2048 };
}
