using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Directory;

namespace TameMyCerts.Acme.Server.Protocol;

/// <summary>
/// Turns a Profile a client named and cannot have, or a directory with none to offer, into the
/// problem document its user reads, and a Certificate Template's defect into the words an
/// administrator reads.
/// </summary>
/// <remarks>
/// A Profile the client named is <c>invalidProfile</c>, which is what draft-ietf-acme-profiles
/// gives a client to act on. A name nothing carries and a Certificate Template that exists and
/// cannot be served are answered alike (ADR 0086): the client learns nothing about the PKI beyond
/// what the landing page shows. The defect with its remedy — grant a permission, change a template
/// setting, use another template — is <see cref="Describe(ServabilityDefect, string, string)"/>, for the
/// Readiness Report and the Diagnostic Log. A directory with no Profile to offer is a different
/// thing: nothing the client said is wrong, so it is <c>noProfileOffered</c> and 503 (ADR 0055).
/// </remarks>
public static class ProfileProblems
{
    /// <summary>
    /// The problem document answered while the directory offers no Profile at all (ADR 0055): 503,
    /// under this server's own type, because the deployment, not the request, is what is wrong. The
    /// detail sends an administrator reading a client's log to the one place that names each
    /// Certificate Template's defect. It carries <paramref name="retryAfter"/>, the discovery refresh
    /// interval, because the next read of Active Directory is the earliest the answer can change.
    /// </summary>
    public static AcmeProblem NoneOffered(TimeSpan retryAfter) => new()
    {
        RetryAfter = retryAfter,
        Type = AcmeProblemTypes.NoProfileOffered,
        Status = StatusCodes.Status503ServiceUnavailable,
        Detail =
            "This ACME Server offers no profile at the moment. Its administrators find the reason in its " +
            "Readiness Report.",
    };

    /// <summary>The problem document for a name no Certificate Template carries.</summary>
    public static AcmeProblem Unknown(string profileName) => new()
    {
        Type = AcmeProblemTypes.InvalidProfile,
        Status = StatusCodes.Status400BadRequest,
        Detail =
            $"This ACME Server offers no profile named '{ProblemDetail.Echo(profileName)}'. The profiles it offers " +
            "are listed under meta.profiles in the directory. Use a name exactly as listed there.",
    };

    /// <summary>
    /// The problem document for an Order whose Certificate Template was Servable when the Order was
    /// placed and is not now: the Profile is no longer offered and a new Order is the way on. It
    /// names no defect and no remedy, because a client learns nothing about the PKI beyond what the
    /// landing page shows (ADR 0086); the administrator finds both in the Readiness Report and, with
    /// the Account and Order, in the Diagnostic Log.
    /// </summary>
    public static AcmeProblem NoLongerOffered(string profileName) => new()
    {
        Type = AcmeProblemTypes.InvalidProfile,
        Status = StatusCodes.Status400BadRequest,
        Detail =
            $"This ACME Server no longer offers the profile '{ProblemDetail.Echo(profileName)}'. The profiles it " +
            "offers are listed under meta.profiles in the directory; place a new Order.",
    };

    /// <summary>
    /// What stops the Certificate Template being served on one Certification Authority, for a
    /// reader of the Readiness Report: as <see cref="Describe(ServabilityDefect, string, string)"/>,
    /// except that a missing Enroll permission the Certification Authority itself answered, while
    /// its directory copy grants it, says so, since the remedy then lies elsewhere (ADR 0061).
    /// </summary>
    public static string Describe(
        ServabilityDefect defect,
        string certificateTemplate,
        string statedKeyAlgorithm,
        bool refusedByCertificationAuthority) =>
        defect is ServabilityDefect.CertificationAuthorityEnrollPermissionMissing && refusedByCertificationAuthority
            ? $"Certificate Template '{certificateTemplate}' is published on a Certification Authority that refused to let " +
              "this ACME Server request certificates when it last asked: the Certification Authority itself does not grant " +
              "the Enroll permission (Request Certificates) to the identity this ACME Server runs as, although the copy " +
              "of its permissions in the directory does. A Certification Authority just put into maintenance mode " +
              "answers this until it writes the directory copy. Otherwise grant the permission on its Security tab; if " +
              "the console already shows it granted to a group, the identity's membership of that group has not reached " +
              "its logon token yet."
            : Describe(defect, certificateTemplate, statedKeyAlgorithm);

    /// <summary>What stops the Certificate Template being served, and what to do about it, for a reader of the detail.</summary>
    /// <param name="defect">What stops it.</param>
    /// <param name="certificateTemplate">The Certificate Template's name.</param>
    /// <param name="statedKeyAlgorithm">
    /// The key algorithm the template states, as the directory holds it
    /// (<see cref="TemplateKeyRequirement.StatedAlgorithm"/>). Only a key algorithm this ACME
    /// Server does not match names it, so that an administrator trying the next algorithm sees
    /// what was read from the template.
    /// </param>
    public static string Describe(ServabilityDefect defect, string certificateTemplate, string statedKeyAlgorithm) => defect switch
    {
        ServabilityDefect.CertificationAuthorityNotFound =>
            $"Certificate Template '{certificateTemplate}' is published by no Certification Authority this ACME Server " +
            "knows. Publish it on a Certification Authority in this forest.",

        ServabilityDefect.CertificateTemplateNotPublished =>
            $"Certificate Template '{certificateTemplate}' is published by no Certification Authority. Publish it on " +
            "one, in the Certification Authority console under Certificate Templates.",

        ServabilityDefect.CertificationAuthorityEnrollPermissionMissing =>
            $"Certificate Template '{certificateTemplate}' is published on a Certification Authority that does not let this " +
            "ACME Server request certificates: the Enroll permission (Request Certificates) on the Certification Authority " +
            "itself is not granted to the identity this ACME Server runs as. Authenticated Users hold it by default, and a " +
            "Certification Authority in maintenance mode has had it removed. Grant it on the Certification Authority's " +
            "Security tab; if the console already shows it granted, the copy of the permissions in the directory, which " +
            "the Certification Authority writes when they change, is stale.",

        ServabilityDefect.CertificateTemplateNotLoadedByCertificationAuthority =>
            $"Certificate Template '{certificateTemplate}' is listed in the directory as published on a Certification " +
            "Authority that did not name it among the Certificate Templates it has loaded when this ACME Server last " +
            "asked, and would refuse a request for it. A Certification Authority picks up a newly published template " +
            "once the change has replicated to the domain controller it reads from; wait for that, or restart its " +
            "Active Directory Certificate Services service.",

        ServabilityDefect.TemplateSchemaVersionUnsupported =>
            $"Certificate Template '{certificateTemplate}' is of schema version 1 or 2, which states its key " +
            "algorithm in a form this ACME Server does not read. Duplicate the template with a compatibility " +
            "setting of Windows Server 2008 or later and publish the copy, which is what Active Directory " +
            "Certificate Services recommends in any case.",

        ServabilityDefect.CertificateTemplateOidShared =>
            $"Certificate Template '{certificateTemplate}' carries the same msPKI-Cert-Template-OID as another " +
            "Certificate Template, which an import of a copied template object leaves behind. That OID is what this " +
            "ACME Server remembers each certificate's template by, so neither of the two is served. Duplicate the " +
            "template in the Certificate Templates console, which gives the copy an OID of its own, and delete the " +
            "imported one.",

        ServabilityDefect.LegacyProviderTemplate =>
            $"Certificate Template '{certificateTemplate}' asks for a legacy cryptographic service provider, so its " +
            "key algorithm lives in a provider list this ACME Server does not read. Set the provider category to " +
            "Key Storage Provider on the template's Cryptography tab.",

        ServabilityDefect.CertificationAuthorityTemplate =>
            $"Certificate Template '{certificateTemplate}' issues Certification Authority certificates, which this " +
            "ACME Server never serves. Name a template for end-entity certificates.",

        ServabilityDefect.EnrollPermissionMissing =>
            $"This ACME Server does not hold the Enroll permission on Certificate Template '{certificateTemplate}'. " +
            "Grant Enroll on the template to the identity this ACME Server runs as.",

        ServabilityDefect.NotOfflineTemplate =>
            $"Certificate Template '{certificateTemplate}' builds the subject from Active Directory instead of " +
            "taking it from the request. An ACME client supplies the names it wants certified, so only a template " +
            "configured to supply them in the request can be served.",

        ServabilityDefect.AutoenrollPermissionGranted =>
            $"The identity this ACME Server runs as holds the Autoenroll permission on Certificate Template " +
            $"'{certificateTemplate}', directly, through a group, or through All Extended Rights or Full Control. " +
            "A template it may autoenroll on is meant for that identity's own certificates, such as the ACME " +
            "Server's HTTPS certificate, and is never served to ACME clients. If the template is meant for ACME " +
            "clients, take Autoenroll, All Extended Rights and Full Control away from that identity and its groups " +
            "on the template's Security tab; otherwise nothing needs to change.",

        ServabilityDefect.ExistingCertificateSuppliesSubject =>
            $"Certificate Template '{certificateTemplate}' takes the subject of a renewal from the certificate it " +
            "renews, which is meant for autoenrollment and never for ACME, so it is not served. If the template is " +
            "meant for ACME clients, clear 'Use subject information from existing certificates for autoenrollment " +
            "renewal requests' on its Subject Name tab; otherwise nothing needs to change.",

        ServabilityDefect.RequiresManagerApproval =>
            $"Certificate Template '{certificateTemplate}' requires manager approval, which holds the request " +
            "pending until an administrator acts on it. ACME clients expect a certificate within one exchange, so " +
            "this ACME Server does not serve templates that require approval.",

        ServabilityDefect.NoExtendedKeyUsage =>
            $"Certificate Template '{certificateTemplate}' names no extended key usage, so its certificates would " +
            "be good for any purpose, which is how a Certification Authority template looks. Add the usages the " +
            "certificates are for on the template's Extensions tab.",

        ServabilityDefect.AnyExtendedKeyUsage =>
            $"Certificate Template '{certificateTemplate}' names the Any Purpose extended key usage, so its " +
            "certificates would be good for every purpose, client authentication included. This ACME Server never " +
            "serves such a template. Replace Any Purpose with the usages the certificates are for on the template's " +
            "Extensions tab.",

        ServabilityDefect.KeyAlgorithmUnsupported =>
            $"Certificate Template '{certificateTemplate}' states the key algorithm '{statedKeyAlgorithm}', which no " +
            "certificate signing request can carry or which this ACME Server does not match: only RSA, ECDSA " +
            "P-256, P-384 and P-521, and ML-DSA are served. Choose one of those on the template's Cryptography tab.",

        ServabilityDefect.KeyAlgorithmNotVerifiableOnHost =>
            $"Certificate Template '{certificateTemplate}' issues for ML-DSA keys, whose signatures this host cannot " +
            "verify. Windows Server 2025 at current patch level is required on the ACME Server's host.",

        ServabilityDefect.RequestAgentSignatureCountUnsupported =>
            $"Certificate Template '{certificateTemplate}' requires more than one authorized signature. A " +
            "submission from this ACME Server carries one Request Agent Signature, so no number above one can be " +
            "met. Set the number of authorized signatures to one, or to none.",

        ServabilityDefect.RequestAgentCertificateUnavailable =>
            $"Certificate Template '{certificateTemplate}' requires an authorized signature, and this ACME Server " +
            "holds no Request Agent Certificate that can give it one. It needs a valid certificate in the local " +
            "machine's personal store carrying the Certificate Request Agent application policy, whose private key " +
            "the identity this ACME Server runs as may read.",

        ServabilityDefect.RequestAgentIssuancePolicyNotCarried =>
            $"Certificate Template '{certificateTemplate}' requires an authorized signature from a certificate " +
            "carrying issuance policies, and no Request Agent Certificate this ACME Server holds carries all of " +
            "them, so the Certification Authority would reject every request. Enroll a Request Agent Certificate " +
            "from a template that issues those policies, or change the issuance policies required in the " +
            "signature on the template's issuance requirements. A certificate carrying All Issuance Policies " +
            "(anyPolicy) is not taken to carry a specific one.",

        _ => throw new ArgumentOutOfRangeException(nameof(defect), defect, "Unknown servability defect."),
    };
}
