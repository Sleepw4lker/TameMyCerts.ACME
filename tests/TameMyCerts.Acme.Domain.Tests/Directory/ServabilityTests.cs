using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Domain.Tests.Directory;

/// <summary>
/// Whether a Certificate Template can be served at all, and which of several reasons it cannot
/// is the one an administrator is told. Servability is mechanism, never a judgement of the
/// certificate (ADR 0003).
/// </summary>
public sealed class ServabilityTests
{
    private static CertificateTemplate Servable() => TestTemplates.Servable();

    /// <summary>A Servable Certificate Template that demands the given signature.</summary>
    private static CertificateTemplate Signing(RequestAgentSignatureRequirement signature) =>
        Servable() with { RequestAgentSignature = signature };

    /// <summary>A Request Agent Certificate that could sign, described as selection leaves it.</summary>
    private static RequestAgentCertificate Agent(string thumbprint) =>
        new(
            thumbprint,
            new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc),
            new DateTime(2027, 1, 1, 0, 0, 0, DateTimeKind.Utc),
            new HashSet<string>([RequestAgentCertificateSelection.CertificateRequestAgentPolicy], StringComparer.Ordinal),
            new HashSet<string>(StringComparer.Ordinal),
            PermitsDigitalSignature: true,
            PrivateKeyAccessible: true);

    private static CertificationAuthority Authority(bool enrollPermitted = true, params CertificateTemplate[] templates) =>
        new("CONTOSO-CA", enrollPermitted, templates);

    [Fact]
    public void A_template_with_every_fact_in_order_is_Servable()
    {
        Assert.Null(Servability.TemplateDefectOf(Servable()));
        Assert.Null(Servability.DefectOf(Authority(), Servable()));
    }

    [Fact]
    public void A_Certification_Authority_that_does_not_let_the_Enrollment_Identity_request_certificates_is_the_defect_before_anything_about_the_template()
    {
        // Its permission is what the CA checks first, and it is what an administrator removes to
        // put a CA into maintenance mode: nothing about the template helps there (ADR 0061).
        CertificateTemplate template = Servable() with { EnrollPermitted = false, SchemaVersion = 1, RequiresManagerApproval = true };

        Assert.Equal(
            ServabilityDefect.CertificationAuthorityEnrollPermissionMissing,
            Servability.DefectOf(Authority(enrollPermitted: false), template));
        Assert.Equal(
            ServabilityDefect.CertificationAuthorityEnrollPermissionMissing,
            Servability.DefectOf(Authority(enrollPermitted: false), Servable()));
    }

    [Fact]
    public void A_Certification_Authority_that_itself_Refused_the_Enrollment_Identity_serves_nothing_whatever_its_directory_copy_says()
    {
        // Both must grant, and neither overrides the other (ADR 0061).
        CertificationAuthority refused = Authority(enrollPermitted: true) with { Refused = true };

        Assert.False(refused.GrantsEnroll);
        Assert.Equal(ServabilityDefect.CertificationAuthorityEnrollPermissionMissing, Servability.DefectOf(refused, Servable()));
        Assert.False((Authority(enrollPermitted: false) with { Refused = false }).GrantsEnroll);
    }

    [Fact]
    public void A_template_the_Certification_Authority_has_not_loaded_is_the_defect_after_its_permission_and_before_the_template()
    {
        CertificateTemplate broken = Servable() with { IsOfflineTemplate = false };
        CertificationAuthority notLoaded = Authority() with
        {
            TemplatesNotLoaded = new HashSet<string>([TestOids.For("AcmeWebServer")], StringComparer.Ordinal),
        };

        Assert.Equal(ServabilityDefect.CertificateTemplateNotLoadedByCertificationAuthority, Servability.DefectOf(notLoaded, broken));
        Assert.Equal(
            ServabilityDefect.CertificationAuthorityEnrollPermissionMissing,
            Servability.DefectOf(notLoaded with { Refused = true }, broken));
        Assert.Null(Servability.DefectOf(notLoaded, TestTemplates.Servable("AcmeClient")));
    }

    [Fact]
    public void Across_its_publishers_a_template_is_Servable_on_one_that_has_loaded_it_while_another_has_not()
    {
        CertificateTemplate template = Servable();
        HashSet<string> notLoaded = new([TestOids.For("AcmeWebServer")], StringComparer.Ordinal);
        CertificationAuthority lagging = Authority(templates: template) with { TemplatesNotLoaded = notLoaded };
        CertificationAuthority current = new("FABRIKAM-CA", EnrollPermitted: true, [template]);

        Assert.Null(Servability.DefectOf([lagging, current], template));
        Assert.Equal(
            ServabilityDefect.CertificateTemplateNotLoadedByCertificationAuthority,
            Servability.DefectOf([lagging, current with { TemplatesNotLoaded = notLoaded }], template));

        // A publisher that has loaded it but Refuses is no help either: the story is still that
        // no publisher that would take a request has the template.
        Assert.Equal(
            ServabilityDefect.CertificateTemplateNotLoadedByCertificationAuthority,
            Servability.DefectOf([lagging, current with { Refused = true }], template));
    }

    [Fact]
    public void Across_its_publishers_a_template_is_Servable_while_one_of_them_lets_the_Enrollment_Identity_request_certificates()
    {
        CertificateTemplate template = Servable();
        CertificationAuthority[] publishers = [Authority(enrollPermitted: false, template), new("FABRIKAM-CA", EnrollPermitted: true, [template])];

        Assert.Null(Servability.DefectOf(publishers, template));
    }

    [Fact]
    public void Across_its_publishers_a_template_reports_its_own_defect_while_one_of_them_would_let_it_through()
    {
        // The Certification Authority denying is not what stops it: the other one would serve it,
        // were the template in order, so the template is what to fix.
        CertificateTemplate template = Servable() with { IsOfflineTemplate = false };
        CertificationAuthority[] publishers = [Authority(enrollPermitted: false, template), new("FABRIKAM-CA", EnrollPermitted: true, [template])];

        Assert.Equal(ServabilityDefect.NotOfflineTemplate, Servability.DefectOf(publishers, template));
    }

    [Fact]
    public void Across_its_publishers_a_template_no_Certification_Authority_lets_through_reports_their_permission_whatever_its_own_defects()
    {
        CertificateTemplate template = Servable() with { IsOfflineTemplate = false };
        CertificationAuthority[] publishers = [Authority(enrollPermitted: false, template), new("FABRIKAM-CA", EnrollPermitted: false, [template])];

        Assert.Equal(ServabilityDefect.CertificationAuthorityEnrollPermissionMissing, Servability.DefectOf(publishers, template));
    }

    [Fact]
    public void A_template_with_no_publisher_at_all_is_not_published()
    {
        Assert.Equal(ServabilityDefect.CertificateTemplateNotPublished, Servability.DefectOf([], Servable()));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    public void A_template_below_schema_version_3_is_refused_for_that_before_anything_else(int schemaVersion)
    {
        // Such a template states its key algorithm in a provider list the ACME Server does not
        // read (ADR 0052), and carries none of the attributes the other checks read, so every one
        // of them would fail on it for the wrong reason.
        CertificateTemplate template = Servable() with
        {
            SchemaVersion = schemaVersion,
            EnrollPermitted = false,
            IsOfflineTemplate = false,
            RequiresManagerApproval = true,
        };

        Assert.Equal(ServabilityDefect.TemplateSchemaVersionUnsupported, Servability.TemplateDefectOf(template));
    }

    [Fact]
    public void A_version_4_template_asking_for_a_legacy_provider_is_refused_for_that()
    {
        Assert.Equal(
            ServabilityDefect.LegacyProviderTemplate,
            Servability.TemplateDefectOf(Servable() with { UsesLegacyProvider = true, EnrollPermitted = false }));
    }

    [Fact]
    public void A_Certification_Authority_template_is_refused_before_its_permissions_are_looked_at()
    {
        // An administrator must not be sent off to grant Enroll on a template that is never served.
        Assert.Equal(
            ServabilityDefect.CertificationAuthorityTemplate,
            Servability.TemplateDefectOf(Servable() with { IsCertificationAuthorityTemplate = true, EnrollPermitted = false }));
    }

    [Fact]
    public void Reports_a_missing_Enroll_permission()
    {
        Assert.Equal(ServabilityDefect.EnrollPermissionMissing, Servability.TemplateDefectOf(Servable() with { EnrollPermitted = false }));
    }

    [Fact]
    public void Reports_a_Certificate_Template_that_is_not_a_Offline_Template()
    {
        Assert.Equal(ServabilityDefect.NotOfflineTemplate, Servability.TemplateDefectOf(Servable() with { IsOfflineTemplate = false }));
    }

    [Fact]
    public void Reports_a_Certificate_Template_that_requires_manager_approval()
    {
        Assert.Equal(ServabilityDefect.RequiresManagerApproval, Servability.TemplateDefectOf(Servable() with { RequiresManagerApproval = true }));
    }

    [Fact]
    public void Reports_a_Certificate_Template_the_Enrollment_Identity_may_autoenroll_on()
    {
        Assert.Equal(
            ServabilityDefect.AutoenrollPermissionGranted,
            Servability.TemplateDefectOf(Servable() with { AutoenrollPermitted = true }));
    }

    [Fact]
    public void Reports_a_Certificate_Template_whose_renewals_take_the_subject_from_the_existing_certificate()
    {
        Assert.Equal(
            ServabilityDefect.ExistingCertificateSuppliesSubject,
            Servability.TemplateDefectOf(Servable() with { ExistingCertificateSuppliesSubject = true }));
    }

    [Fact]
    public void The_template_for_the_ACME_Servers_own_HTTPS_certificate_is_not_Servable_without_its_manager_approval()
    {
        // The guide's AcmeHostHttps: an Offline Template the Enrollment Identity enrolls on, renewing
        // from the existing certificate's names. Its manager approval is not the only thing keeping it
        // unserved, and is not what an administrator is told stops it (ADR 0123).
        CertificateTemplate hostHttps = TestTemplates.Servable("AcmeHostHttps") with { ExistingCertificateSuppliesSubject = true, RequiresManagerApproval = true };

        Assert.Equal(ServabilityDefect.ExistingCertificateSuppliesSubject, Servability.TemplateDefectOf(hostHttps));
        Assert.Equal(
            ServabilityDefect.ExistingCertificateSuppliesSubject,
            Servability.TemplateDefectOf(hostHttps with { RequiresManagerApproval = false }));
        Assert.Equal(
            ServabilityDefect.AutoenrollPermissionGranted,
            Servability.TemplateDefectOf(hostHttps with { RequiresManagerApproval = false, AutoenrollPermitted = true }));
        Assert.Equal(
            ServabilityDefect.AutoenrollPermissionGranted,
            Servability.TemplateDefectOf(hostHttps with { RequiresManagerApproval = false, ExistingCertificateSuppliesSubject = false, AutoenrollPermitted = true }));
    }

    [Fact]
    public void The_Request_Agent_template_is_still_refused_for_building_its_subject_from_the_directory()
    {
        // The guide grants the host Autoenroll on it; it was never an Offline Template, and that
        // remains what the Readiness Report says about it.
        CertificateTemplate requestAgent = TestTemplates.Servable("AcmeRequestAgent") with { IsOfflineTemplate = false, AutoenrollPermitted = true };

        Assert.Equal(ServabilityDefect.NotOfflineTemplate, Servability.TemplateDefectOf(requestAgent));
    }

    [Fact]
    public void Reports_the_missing_Enroll_permission_first_when_several_defects_apply()
    {
        // Precedence is fixed so the reported defect is stable: an administrator granting Enroll and
        // re-testing must not be told a different story each time.
        CertificateTemplate template = Servable() with
        {
            EnrollPermitted = false,
            IsOfflineTemplate = false,
            RequiresManagerApproval = true,
        };

        Assert.Equal(ServabilityDefect.EnrollPermissionMissing, Servability.TemplateDefectOf(template));
    }

    [Fact]
    public void Reports_the_template_flag_before_manager_approval_when_both_apply()
    {
        Assert.Equal(
            ServabilityDefect.NotOfflineTemplate,
            Servability.TemplateDefectOf(Servable() with { IsOfflineTemplate = false, RequiresManagerApproval = true }));
    }

    [Fact]
    public void A_template_naming_no_extended_key_usage_is_refused_because_that_is_how_a_CA_template_looks()
    {
        Assert.Equal(
            ServabilityDefect.NoExtendedKeyUsage,
            Servability.TemplateDefectOf(Servable() with { ExtendedKeyUsages = new HashSet<string>() }));
    }

    [Theory]
    [InlineData("2.5.29.37.0")]
    [InlineData("2.5.29.37.0", "1.3.6.1.5.5.7.3.1")]
    public void A_template_naming_Any_Purpose_is_refused_because_its_certificates_would_be_good_for_every_purpose(params string[] usages)
    {
        Assert.Equal(
            ServabilityDefect.AnyExtendedKeyUsage,
            Servability.TemplateDefectOf(Servable() with { ExtendedKeyUsages = new HashSet<string>(usages) }));
    }

    [Fact]
    public void A_template_stating_an_algorithm_no_CSR_can_carry_is_refused_naming_that()
    {
        Assert.Equal(
            ServabilityDefect.KeyAlgorithmUnsupported,
            Servability.TemplateDefectOf(Servable() with { Key = new TemplateKeyRequirement("DH", null, 0, VerifiableOnThisHost: true) }));
    }

    [Fact]
    public void A_template_for_a_key_this_host_cannot_verify_is_refused_on_this_host()
    {
        // ML-DSA on a host without post-quantum CNG: the proof of possession could not be checked.
        Assert.Equal(
            ServabilityDefect.KeyAlgorithmNotVerifiableOnHost,
            Servability.TemplateDefectOf(Servable() with { Key = new TemplateKeyRequirement("ML-DSA:65", KeyAlgorithm.MlDsa65, 15616, VerifiableOnThisHost: false) }));
    }

    [Fact]
    public void A_template_with_both_a_key_defect_and_a_Request_Agent_Signature_defect_reports_the_key_defect()
    {
        // The key is judged first: no CSR could be matched to the template, whatever signs it.
        CertificateTemplate signing = Signing(new RequestAgentSignatureRequirement(RequiredCount: 1, RequestAgentCertificateChoice.None));
        CertificateTemplate template = signing with { Key = new TemplateKeyRequirement("DH", null, 0, VerifiableOnThisHost: true) };

        Assert.Equal(ServabilityDefect.KeyAlgorithmUnsupported, Servability.TemplateDefectOf(template));
    }

    [Fact]
    public void Serves_a_Certificate_Template_that_demands_a_Request_Agent_Signature_it_can_be_given()
    {
        CertificateTemplate template = Signing(new RequestAgentSignatureRequirement(
            RequiredCount: 1,
            new RequestAgentCertificateChoice(Agent("AAAA"), NewerWithUnreadableKey: null, IssuancePoliciesUnmet: false)));

        Assert.Null(Servability.TemplateDefectOf(template));
        Assert.Equal("AAAA", template.RequestAgentSignature.Signer?.Thumbprint);
    }

    [Fact]
    public void Refuses_a_Certificate_Template_that_demands_a_Request_Agent_Signature_with_no_certificate_to_give_it()
    {
        Assert.Equal(
            ServabilityDefect.RequestAgentCertificateUnavailable,
            Servability.TemplateDefectOf(Signing(new RequestAgentSignatureRequirement(RequiredCount: 1, RequestAgentCertificateChoice.None))));
    }

    [Fact]
    public void Refuses_a_Certificate_Template_whose_issuance_policies_no_Request_Agent_Certificate_carries_naming_that()
    {
        // A certificate is there and would sign but for the issuance policies the template
        // demands; "no certificate" would send the administrator looking for the wrong thing.
        Assert.Equal(
            ServabilityDefect.RequestAgentIssuancePolicyNotCarried,
            Servability.TemplateDefectOf(Signing(new RequestAgentSignatureRequirement(
                RequiredCount: 1,
                new RequestAgentCertificateChoice(Selected: null, NewerWithUnreadableKey: null, IssuancePoliciesUnmet: true)))));
    }

    [Fact]
    public void Refuses_a_Certificate_Template_that_demands_more_than_one_authorized_signature()
    {
        // One Request Agent Signature is all a submission carries, so no number above one can be
        // met however many certificates the host holds.
        Assert.Equal(
            ServabilityDefect.RequestAgentSignatureCountUnsupported,
            Servability.TemplateDefectOf(Signing(new RequestAgentSignatureRequirement(
                RequiredCount: 2,
                new RequestAgentCertificateChoice(Agent("AAAA"), NewerWithUnreadableKey: null, IssuancePoliciesUnmet: false)))));
    }

    [Fact]
    public void A_Certificate_Template_that_demands_no_signature_signs_with_nothing_whatever_the_store_holds()
    {
        CertificateTemplate template = Signing(new RequestAgentSignatureRequirement(
            RequiredCount: 0,
            new RequestAgentCertificateChoice(Agent("AAAA"), NewerWithUnreadableKey: null, IssuancePoliciesUnmet: false)));

        Assert.Null(Servability.TemplateDefectOf(template));
        Assert.Null(template.RequestAgentSignature.Signer);
    }

    [Fact]
    public void Counts_the_Servable_Published_Templates_of_a_view_Published_Template_by_Published_Template()
    {
        CertificateTemplate shared = TestTemplates.Servable("Shared");

        int count = Servability.ServableCount(
        [
            new CertificationAuthority("CONTOSO-CA", EnrollPermitted: true, [shared, TestTemplates.Servable("Blocked") with { EnrollPermitted = false }]),
            new CertificationAuthority("FABRIKAM-CA", EnrollPermitted: true, [shared]),
            new CertificationAuthority("NORTHWIND-CA", EnrollPermitted: false, [shared, TestTemplates.Servable("Other")]),
        ]);

        Assert.Equal(2, count);
    }

    [Fact]
    public void A_template_sharing_its_OID_with_another_is_not_Servable_after_its_schema_version_and_before_anything_else()
    {
        // ADR 0063: nothing it issued could be remembered by what identifies it.
        CertificateTemplate shared = Servable() with { OidShared = true, EnrollPermitted = false };

        Assert.Equal(ServabilityDefect.CertificateTemplateOidShared, Servability.TemplateDefectOf(shared));
        Assert.Equal(ServabilityDefect.TemplateSchemaVersionUnsupported, Servability.TemplateDefectOf(shared with { SchemaVersion = 2 }));
        Assert.False(shared.IsIdentifiable);
        Assert.True(Servable().IsIdentifiable);
    }
}
