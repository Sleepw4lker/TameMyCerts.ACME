using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Domain.Tests.Directory;

/// <summary>Certificate Templates as a test states them: Servable unless the test says otherwise.</summary>
internal static class TestTemplates
{
    public const string ServerAuthentication = "1.3.6.1.5.5.7.3.1";
    public const string ClientAuthentication = "1.3.6.1.5.5.7.3.2";

    /// <summary>A Servable template for ECDSA P-256 keys with the server authentication usage, at the given revision.</summary>
    public static CertificateTemplate Servable(
        string name = "AcmeWebServer",
        int revision = 7,
        KeyAlgorithm algorithm = KeyAlgorithm.EcdsaP256,
        int minimumRsaKeySize = 2048,
        params string[] extendedKeyUsages) =>
        new(
            name,
            TestOids.For(name),
            DisplayName: name + " (display)",
            EnrollPermitted: true,
            IsOfflineTemplate: true,
            RequiresManagerApproval: false,
            MajorRevision: revision,
            OverlapPeriod: TimeSpan.FromDays(42),
            SchemaVersion: 4,
            UsesLegacyProvider: false,
            IsCertificationAuthorityTemplate: false,
            ExtendedKeyUsages: new HashSet<string>(extendedKeyUsages.Length is 0 ? [ServerAuthentication] : extendedKeyUsages, StringComparer.Ordinal),
            Key: Key(algorithm, minimumRsaKeySize),
            RequestAgentSignature: RequestAgentSignatureRequirement.None,
            SupersededTemplates: new HashSet<string>(StringComparer.Ordinal));

    /// <summary>
    /// The template with the templates of these names in its Superseded Templates list, resolved to
    /// their OIDs as discovery resolves the names the console's Superseded Templates tab writes.
    /// </summary>
    public static CertificateTemplate Superseding(this CertificateTemplate template, params string[] names) =>
        template with { SupersededTemplates = new HashSet<string>(names.Select(TestOids.For), StringComparer.Ordinal) };

    /// <summary>The key requirement a template states for the algorithm, as the AD CS console writes it.</summary>
    public static TemplateKeyRequirement Key(KeyAlgorithm algorithm, int minimumRsaKeySize = 2048) =>
        new(TemplateName(algorithm), algorithm, minimumRsaKeySize, VerifiableOnThisHost: true);

    private static string TemplateName(KeyAlgorithm algorithm) => algorithm switch
    {
        KeyAlgorithm.Rsa => "RSA",
        KeyAlgorithm.EcdsaP256 => "ECDSA_P256",
        KeyAlgorithm.EcdsaP384 => "ECDSA_P384",
        KeyAlgorithm.EcdsaP521 => "ECDSA_P521",
        KeyAlgorithm.MlDsa44 => "ML-DSA:44",
        KeyAlgorithm.MlDsa65 => "ML-DSA:65",
        _ => "ML-DSA:87",
    };
}
