namespace TameMyCerts.Acme.Domain.Directory;

/// <summary>
/// Decides whether a Published Template is Servable: able to issue a certificate to an ACME client
/// at all.
/// </summary>
/// <remarks>
/// <para>
/// Servability is a question of mechanism only: can a certificate be issued this way. The ACME
/// Server makes no judgement about whether the resulting certificate is a good idea; that is the
/// Certification Authority's business (ADR 0003).
/// </para>
/// <para>
/// It is judged on the combination of a Certification Authority and a Certificate Template (ADR
/// 0061). The Certification Authority's own permission comes first: one that does not let the
/// Enrollment Identity request certificates at all serves nothing, whatever its templates say, and
/// that is what an AD CS administrator does to put a CA into maintenance mode. It is granted only
/// when both the directory's copy and the Certification Authority's own answer to the Connect-Only
/// Probe grant it (ADR 0061). Next, whether the Certification Authority has loaded the template at
/// all; every fact judged after that is a fact about the template object, the same on every
/// Certification Authority that publishes it.
/// </para>
/// </remarks>
public static class Servability
{
    /// <summary>The lowest schema version that states its key algorithm where this ACME Server reads it (ADR 0052).</summary>
    public const int MinimumSchemaVersion = 3;

    /// <summary>The Any Purpose extended key usage, which makes a certificate good for every purpose; a template naming it is never served.</summary>
    public const string AnyExtendedKeyUsage = "2.5.29.37.0";

    /// <summary>
    /// What stops a Published Template being served, or null when nothing does: the Certification
    /// Authority's permission first, then whether it has loaded the template, then the template's
    /// own defects.
    /// </summary>
    public static ServabilityDefect? DefectOf(CertificationAuthority certificationAuthority, CertificateTemplate certificateTemplate)
    {
        if (!certificationAuthority.GrantsEnroll)
        {
            return ServabilityDefect.CertificationAuthorityEnrollPermissionMissing;
        }

        return certificationAuthority.TemplatesNotLoaded.Contains(certificateTemplate.Oid)
            ? ServabilityDefect.CertificateTemplateNotLoadedByCertificationAuthority
            : TemplateDefectOf(certificateTemplate);
    }

    /// <summary>
    /// What stops a Certificate Template being a Profile, across the Certification Authorities
    /// publishing it, or null when at least one of its Published Templates is Servable. While one
    /// publisher lets the Enrollment Identity request certificates and has loaded the template, the
    /// template's own defect is what stops it and is reported; only when none does is the
    /// Certification Authorities' permission, or their not having loaded it, the story.
    /// </summary>
    public static ServabilityDefect? DefectOf(IEnumerable<CertificationAuthority> publishers, CertificateTemplate certificateTemplate)
    {
        bool published = false;
        bool permitted = false;
        bool loaded = false;

        foreach (CertificationAuthority publisher in publishers)
        {
            published = true;
            permitted |= publisher.GrantsEnroll;
            loaded |= publisher.GrantsEnroll && !publisher.TemplatesNotLoaded.Contains(certificateTemplate.Oid);
        }

        if (!published)
        {
            return ServabilityDefect.CertificateTemplateNotPublished;
        }

        if (!permitted)
        {
            return ServabilityDefect.CertificationAuthorityEnrollPermissionMissing;
        }

        return loaded ? TemplateDefectOf(certificateTemplate) : ServabilityDefect.CertificateTemplateNotLoadedByCertificationAuthority;
    }

    /// <summary>
    /// What stops a Certificate Template being served on a Certification Authority that lets the
    /// Enrollment Identity request certificates, or null when nothing does. Precedence is fixed
    /// rather than incidental: an administrator working through the defects must be told the same
    /// story each time they retry.
    /// </summary>
    public static ServabilityDefect? TemplateDefectOf(CertificateTemplate certificateTemplate)
    {
        // First, because an older template carries none of the attributes the checks below read,
        // and would otherwise be refused for a flag it does not have rather than for what it is.
        if (certificateTemplate.SchemaVersion < MinimumSchemaVersion)
        {
            return ServabilityDefect.TemplateSchemaVersionUnsupported;
        }

        // Before anything about what the template issues: a template that cannot be told apart
        // from every other cannot be remembered on the Orders and Issuance Records it would produce.
        // One without an OID never gets here: discovery skips it (ADR 0115).
        if (certificateTemplate.OidShared)
        {
            return ServabilityDefect.CertificateTemplateOidShared;
        }

        if (certificateTemplate.UsesLegacyProvider)
        {
            return ServabilityDefect.LegacyProviderTemplate;
        }

        // Before the permissions: a CA template is never served, and an administrator must not be
        // sent off to grant Enroll on one.
        if (certificateTemplate.IsCertificationAuthorityTemplate)
        {
            return ServabilityDefect.CertificationAuthorityTemplate;
        }

        if (!certificateTemplate.EnrollPermitted)
        {
            return ServabilityDefect.EnrollPermissionMissing;
        }

        if (!certificateTemplate.IsOfflineTemplate)
        {
            return ServabilityDefect.NotOfflineTemplate;
        }

        // Before manager approval: a template meant for the identity the ACME Server runs as, or
        // for autoenrollment, is not to be served once its approval is cleared, and an administrator
        // must not be told that the approval is what stops it (ADR 0123).
        if (certificateTemplate.AutoenrollPermitted)
        {
            return ServabilityDefect.AutoenrollPermissionGranted;
        }

        if (certificateTemplate.ExistingCertificateSuppliesSubject)
        {
            return ServabilityDefect.ExistingCertificateSuppliesSubject;
        }

        if (certificateTemplate.RequiresManagerApproval)
        {
            return ServabilityDefect.RequiresManagerApproval;
        }

        if (certificateTemplate.ExtendedKeyUsages.Count is 0)
        {
            return ServabilityDefect.NoExtendedKeyUsage;
        }

        if (certificateTemplate.ExtendedKeyUsages.Contains(AnyExtendedKeyUsage))
        {
            return ServabilityDefect.AnyExtendedKeyUsage;
        }

        return KeyDefectOf(certificateTemplate.Key) ?? SignatureDefectOf(certificateTemplate.RequestAgentSignature);
    }

    /// <summary>
    /// How many Published Templates a view makes Servable: what the service start event records
    /// and what the readiness report publishes, counted the same way in both.
    /// </summary>
    public static int ServableCount(IReadOnlyList<CertificationAuthority> certificationAuthorities) =>
        certificationAuthorities.Sum(certificationAuthority => certificationAuthority.CertificateTemplates
            .Count(certificateTemplate => DefectOf(certificationAuthority, certificateTemplate) is null));

    private static ServabilityDefect? KeyDefectOf(TemplateKeyRequirement key)
    {
        // A template stating no algorithm is a template stating none this ACME Server matches.
        // Discovery skips one written in the syntax that states it (ADR 0115); the others are
        // refused before this for their schema version or their provider.
        if (key.Algorithm is null)
        {
            return ServabilityDefect.KeyAlgorithmUnsupported;
        }

        return key.VerifiableOnThisHost ? null : ServabilityDefect.KeyAlgorithmNotVerifiableOnHost;
    }

    /// <summary>
    /// What stops a Certificate Template that demands a Request Agent Signature from being served.
    /// A template demanding none has no defect of this kind, whatever the store holds.
    /// </summary>
    private static ServabilityDefect? SignatureDefectOf(RequestAgentSignatureRequirement signature)
    {
        if (!signature.IsDemanded)
        {
            return null;
        }

        if (signature.RequiredCount > 1)
        {
            return ServabilityDefect.RequestAgentSignatureCountUnsupported;
        }

        if (signature.Certificate.Selected is not null)
        {
            return null;
        }

        return signature.Certificate.IssuancePoliciesUnmet
            ? ServabilityDefect.RequestAgentIssuancePolicyNotCarried
            : ServabilityDefect.RequestAgentCertificateUnavailable;
    }
}
