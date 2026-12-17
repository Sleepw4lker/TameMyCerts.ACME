using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Server.Protocol;

namespace TameMyCerts.Acme.Server.Tests.Protocol;

/// <summary>
/// What a client is told when it names a profile it cannot have, and the words an administrator
/// reads for each defect: the Readiness Report and the Diagnostic Log carry the remedy (ADR 0086),
/// the client does not. This covers every defect that exists so that one added without words fails here.
/// </summary>
public sealed class ProfileProblemsTests
{
    /// <summary>The key algorithm the template states, which only a defect about that algorithm names.</summary>
    private const string StatedAlgorithm = "SLH-DSA";

    [Fact]
    public void Only_a_key_algorithm_the_ACME_Server_does_not_match_names_the_algorithm_the_template_states()
    {
        // The name is what was read from the template, so an administrator trying the next
        // algorithm sees it; every other defect is about something else and does not mention it.
        Assert.All(
            Enum.GetValues<ServabilityDefect>().Where(defect => defect is not ServabilityDefect.KeyAlgorithmUnsupported),
            defect => Assert.DoesNotContain(StatedAlgorithm, ProfileProblems.Describe(defect, "AcmeWebServer", StatedAlgorithm), StringComparison.Ordinal));
        Assert.Contains(
            "states the key algorithm 'ECDH_brainpoolP256r1',",
            ProfileProblems.Describe(ServabilityDefect.KeyAlgorithmUnsupported, "AcmeWebServer", "ECDH_brainpoolP256r1"),
            StringComparison.Ordinal);
    }

    [Fact]
    public void Refuses_to_invent_a_description_for_an_unknown_defect()
    {
        // Falling back to a generic "not available" would lose the thing that makes the
        // description worth having, the specific remedy, and would do so silently.
        ArgumentOutOfRangeException refused = Assert.Throws<ArgumentOutOfRangeException>(() =>
            ProfileProblems.Describe((ServabilityDefect)int.MaxValue, "AcmeWebServer", StatedAlgorithm));

        Assert.Equal("defect", refused.ParamName);
        Assert.StartsWith("Unknown servability defect.", refused.Message);
    }

    /// <summary>
    /// The exact words of every defect, as the Readiness Report and the Diagnostic Log give them. An
    /// administrator acts on the remedy, so a sentence lost from one is a remedy lost.
    /// </summary>
    public static TheoryData<ServabilityDefect, string> Descriptions => new()
    {
        { ServabilityDefect.CertificationAuthorityNotFound, "Certificate Template 'AcmeWebServer' is published by no Certification Authority this ACME Server knows. Publish it on a Certification Authority in this forest." },
        { ServabilityDefect.CertificateTemplateNotPublished, "Certificate Template 'AcmeWebServer' is published by no Certification Authority. Publish it on one, in the Certification Authority console under Certificate Templates." },
        { ServabilityDefect.CertificationAuthorityEnrollPermissionMissing, "Certificate Template 'AcmeWebServer' is published on a Certification Authority that does not let this ACME Server request certificates: the Enroll permission (Request Certificates) on the Certification Authority itself is not granted to the identity this ACME Server runs as. Authenticated Users hold it by default, and a Certification Authority in maintenance mode has had it removed. Grant it on the Certification Authority's Security tab; if the console already shows it granted, the copy of the permissions in the directory, which the Certification Authority writes when they change, is stale." },
        { ServabilityDefect.CertificateTemplateNotLoadedByCertificationAuthority, "Certificate Template 'AcmeWebServer' is listed in the directory as published on a Certification Authority that did not name it among the Certificate Templates it has loaded when this ACME Server last asked, and would refuse a request for it. A Certification Authority picks up a newly published template once the change has replicated to the domain controller it reads from; wait for that, or restart its Active Directory Certificate Services service." },
        { ServabilityDefect.TemplateSchemaVersionUnsupported, "Certificate Template 'AcmeWebServer' is of schema version 1 or 2, which states its key algorithm in a form this ACME Server does not read. Duplicate the template with a compatibility setting of Windows Server 2008 or later and publish the copy, which is what Active Directory Certificate Services recommends in any case." },
        { ServabilityDefect.CertificateTemplateOidShared, "Certificate Template 'AcmeWebServer' carries the same msPKI-Cert-Template-OID as another Certificate Template, which an import of a copied template object leaves behind. That OID is what this ACME Server remembers each certificate's template by, so neither of the two is served. Duplicate the template in the Certificate Templates console, which gives the copy an OID of its own, and delete the imported one." },
        { ServabilityDefect.LegacyProviderTemplate, "Certificate Template 'AcmeWebServer' asks for a legacy cryptographic service provider, so its key algorithm lives in a provider list this ACME Server does not read. Set the provider category to Key Storage Provider on the template's Cryptography tab." },
        { ServabilityDefect.CertificationAuthorityTemplate, "Certificate Template 'AcmeWebServer' issues Certification Authority certificates, which this ACME Server never serves. Name a template for end-entity certificates." },
        { ServabilityDefect.EnrollPermissionMissing, "This ACME Server does not hold the Enroll permission on Certificate Template 'AcmeWebServer'. Grant Enroll on the template to the identity this ACME Server runs as." },
        { ServabilityDefect.NotOfflineTemplate, "Certificate Template 'AcmeWebServer' builds the subject from Active Directory instead of taking it from the request. An ACME client supplies the names it wants certified, so only a template configured to supply them in the request can be served." },
        { ServabilityDefect.AutoenrollPermissionGranted, "The identity this ACME Server runs as holds the Autoenroll permission on Certificate Template 'AcmeWebServer', directly, through a group, or through All Extended Rights or Full Control. A template it may autoenroll on is meant for that identity's own certificates, such as the ACME Server's HTTPS certificate, and is never served to ACME clients. If the template is meant for ACME clients, take Autoenroll, All Extended Rights and Full Control away from that identity and its groups on the template's Security tab; otherwise nothing needs to change." },
        { ServabilityDefect.ExistingCertificateSuppliesSubject, "Certificate Template 'AcmeWebServer' takes the subject of a renewal from the certificate it renews, which is meant for autoenrollment and never for ACME, so it is not served. If the template is meant for ACME clients, clear 'Use subject information from existing certificates for autoenrollment renewal requests' on its Subject Name tab; otherwise nothing needs to change." },
        { ServabilityDefect.RequiresManagerApproval, "Certificate Template 'AcmeWebServer' requires manager approval, which holds the request pending until an administrator acts on it. ACME clients expect a certificate within one exchange, so this ACME Server does not serve templates that require approval." },
        { ServabilityDefect.NoExtendedKeyUsage, "Certificate Template 'AcmeWebServer' names no extended key usage, so its certificates would be good for any purpose, which is how a Certification Authority template looks. Add the usages the certificates are for on the template's Extensions tab." },
        { ServabilityDefect.AnyExtendedKeyUsage, "Certificate Template 'AcmeWebServer' names the Any Purpose extended key usage, so its certificates would be good for every purpose, client authentication included. This ACME Server never serves such a template. Replace Any Purpose with the usages the certificates are for on the template's Extensions tab." },
        { ServabilityDefect.KeyAlgorithmUnsupported, "Certificate Template 'AcmeWebServer' states the key algorithm 'SLH-DSA', which no certificate signing request can carry or which this ACME Server does not match: only RSA, ECDSA P-256, P-384 and P-521, and ML-DSA are served. Choose one of those on the template's Cryptography tab." },
        { ServabilityDefect.KeyAlgorithmNotVerifiableOnHost, "Certificate Template 'AcmeWebServer' issues for ML-DSA keys, whose signatures this host cannot verify. Windows Server 2025 at current patch level is required on the ACME Server's host." },
        { ServabilityDefect.RequestAgentSignatureCountUnsupported, "Certificate Template 'AcmeWebServer' requires more than one authorized signature. A submission from this ACME Server carries one Request Agent Signature, so no number above one can be met. Set the number of authorized signatures to one, or to none." },
        { ServabilityDefect.RequestAgentCertificateUnavailable, "Certificate Template 'AcmeWebServer' requires an authorized signature, and this ACME Server holds no Request Agent Certificate that can give it one. It needs a valid certificate in the local machine's personal store carrying the Certificate Request Agent application policy, whose private key the identity this ACME Server runs as may read." },
        { ServabilityDefect.RequestAgentIssuancePolicyNotCarried, "Certificate Template 'AcmeWebServer' requires an authorized signature from a certificate carrying issuance policies, and no Request Agent Certificate this ACME Server holds carries all of them, so the Certification Authority would reject every request. Enroll a Request Agent Certificate from a template that issues those policies, or change the issuance policies required in the signature on the template's issuance requirements. A certificate carrying All Issuance Policies (anyPolicy) is not taken to carry a specific one." },
    };

    [Fact]
    public void Every_defect_has_its_exact_words_pinned()
    {
        Assert.Equal(
            Enum.GetValues<ServabilityDefect>().Order(),
            Descriptions.Select(row => row.Data.Item1).Order());
    }

    [Theory]
    [MemberData(nameof(Descriptions))]
    public void Describes_each_defect_in_these_exact_words(ServabilityDefect defect, string description)
    {
        Assert.Equal(description, ProfileProblems.Describe(defect, "AcmeWebServer", StatedAlgorithm));
        Assert.Equal(description, ProfileProblems.Describe(defect, "AcmeWebServer", StatedAlgorithm, refusedByCertificationAuthority: false));
    }

    [Fact]
    public void Describes_every_defect_naming_the_template_it_is_given()
    {
        Assert.All(Enum.GetValues<ServabilityDefect>(), defect =>
        {
            string text = ProfileProblems.Describe(defect, "Web Server (ACME) v2", StatedAlgorithm);

            Assert.Contains("'Web Server (ACME) v2'", text, StringComparison.Ordinal);
            Assert.DoesNotContain("AcmeWebServer", text, StringComparison.Ordinal);
        });
    }

    [Fact]
    public void A_profile_no_longer_offered_names_neither_defect_nor_remedy_and_echoes_the_name_bounded()
    {
        AcmeProblem problem = ProfileProblems.NoLongerOffered(new string('a', 300));

        Assert.Equal(AcmeProblemTypes.InvalidProfile, problem.Type);
        Assert.Equal(400, problem.Status);
        Assert.Contains("no longer offers", problem.Detail);
        Assert.Contains("place a new Order", problem.Detail);
        Assert.Contains($"'{new string('a', 64)}...'", problem.Detail);
    }

    [Fact]
    public void A_missing_Enroll_permission_the_Certification_Authority_itself_answered_says_so_and_where_else_to_look()
    {
        // The directory copy grants it, so its staleness is not the story; the CA's own answer is
        // (ADR 0061).
        string detail = ProfileProblems.Describe(
            ServabilityDefect.CertificationAuthorityEnrollPermissionMissing,
            "AcmeWebServer",
            StatedAlgorithm,
            refusedByCertificationAuthority: true);

        Assert.Equal(
            "Certificate Template 'AcmeWebServer' is published on a Certification Authority that refused to let this ACME " +
            "Server request certificates when it last asked: the Certification Authority itself does not grant the Enroll " +
            "permission (Request Certificates) to the identity this ACME Server runs as, although the copy of its " +
            "permissions in the directory does. A Certification Authority just put into maintenance mode answers this " +
            "until it writes the directory copy. Otherwise grant the permission on its Security tab; if the console " +
            "already shows it granted to a group, the identity's membership of that group has not reached its logon " +
            "token yet.",
            detail);
        Assert.Equal(
            ProfileProblems.Describe(ServabilityDefect.EnrollPermissionMissing, "AcmeWebServer", StatedAlgorithm),
            ProfileProblems.Describe(ServabilityDefect.EnrollPermissionMissing, "AcmeWebServer", StatedAlgorithm, refusedByCertificationAuthority: true));
    }

    [Fact]
    public void An_unknown_name_points_at_the_directory_and_echoes_the_name_bounded()
    {
        AcmeProblem problem = ProfileProblems.Unknown(new string('a', 300));

        Assert.Equal(AcmeProblemTypes.InvalidProfile, problem.Type);
        Assert.Contains("meta.profiles", problem.Detail);
        Assert.Contains($"'{new string('a', 64)}...'", problem.Detail);
    }
}
