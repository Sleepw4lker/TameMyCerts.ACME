using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Tests.Fakes;

namespace TameMyCerts.Acme.Domain.Tests.Directory;

/// <summary>
/// What the directory offers as Profiles: every Servable Certificate Template at least one
/// Certification Authority publishes, once, however many publish it (ADR 0050).
/// </summary>
public sealed class ProfileCatalogTests
{
    private readonly FakeCertificationAuthorityCatalog _catalog = new();

    private static readonly KeyShape s_p256 = KeyShape.Recorded("1.2.840.10045.2.1 on curve 1.2.840.10045.3.1.7", rsaKeySize: 0);
    private static readonly KeyShape s_rsa2048 = KeyShape.Recorded("1.2.840.113549.1.1.1", rsaKeySize: 2048);

    private ProfileCatalog Profiles => new(_catalog);

    /// <summary>The standing of a template for a certificate requested with this key and these usages, by an Order that named a Profile or not.</summary>
    private TemplateStanding StandingOf(string certificateTemplateOid, KeyShape? key = null, bool profileNamed = false, params string[] requestedExtendedKeyUsages) =>
        Profiles.StandingOf(certificateTemplateOid, key ?? s_p256, new HashSet<string>(requestedExtendedKeyUsages, StringComparer.Ordinal), profileNamed);

    [Fact]
    public void Offers_every_Servable_template_once_ordered_by_name_with_its_display_name_as_description()
    {
        CertificateTemplate shared = TestTemplates.Servable("Shared");
        _catalog.CertificationAuthorities =
        [
            new CertificationAuthority("FABRIKAM-CA", EnrollPermitted: true, [TestTemplates.Servable("Zeta"), shared]),
            new CertificationAuthority("CONTOSO-CA", EnrollPermitted: true, [shared, TestTemplates.Servable("Alpha"), TestTemplates.Servable("Blocked") with { EnrollPermitted = false }]),
        ];

        Assert.Equal(
            [new Profile("Alpha", "Alpha (display) (ECDSA P-256)"), new Profile("Shared", "Shared (display) (ECDSA P-256)"), new Profile("Zeta", "Zeta (display) (ECDSA P-256)")],
            Profiles.Offered);
        Assert.False(Profiles.OffersNoProfile);
    }

    [Fact]
    public void Offers_no_Profile_when_every_published_template_has_a_defect()
    {
        // The fact the directory's availability and the Readiness Report's verdict are decided on
        // (ADR 0055): templates published, none Servable, is as empty as no template at all.
        _catalog.CertificationAuthorities =
        [
            new CertificationAuthority("CONTOSO-CA", EnrollPermitted: true, [TestTemplates.Servable("Blocked") with { EnrollPermitted = false }]),
            new CertificationAuthority("FABRIKAM-CA", EnrollPermitted: true, [TestTemplates.Servable("Manual") with { RequiresManagerApproval = true }]),
        ];

        Assert.True(Profiles.OffersNoProfile);
        Assert.Empty(Profiles.Offered);
    }

    [Fact]
    public void A_template_is_a_Profile_while_one_Certification_Authority_publishing_it_lets_the_Enrollment_Identity_request_certificates()
    {
        // A Certification Authority in maintenance mode takes nothing away from a template another
        // one still serves (ADR 0061); a submission goes only to the one that will take it.
        CertificateTemplate shared = TestTemplates.Servable("Shared");
        _catalog.CertificationAuthorities =
        [
            new CertificationAuthority("CONTOSO-CA", EnrollPermitted: false, [shared, TestTemplates.Servable("ContosoOnly")]),
            new CertificationAuthority("FABRIKAM-CA", EnrollPermitted: true, [shared]),
        ];

        ProfileResolution sharedResolution = Profiles.Resolve("Shared");
        ProfileResolution contosoOnly = Profiles.Resolve("ContosoOnly");

        Assert.Equal([new Profile("Shared", "Shared (display) (ECDSA P-256)")], Profiles.Offered);
        Assert.True(sharedResolution.IsServable);
        Assert.Equal(["FABRIKAM-CA"], Profiles.PublishersOf(TestOids.For("shared")));
        Assert.True(contosoOnly.IsKnown);
        Assert.Equal(ServabilityDefect.CertificationAuthorityEnrollPermissionMissing, contosoOnly.Defect);
        Assert.Empty(Profiles.PublishersOf(TestOids.For("ContosoOnly")));
    }

    [Fact]
    public void Offers_no_Profile_when_no_Certification_Authority_lets_the_Enrollment_Identity_request_certificates()
    {
        _catalog.CertificationAuthorities =
        [
            new CertificationAuthority("CONTOSO-CA", EnrollPermitted: false, [TestTemplates.Servable("AcmeWebServer")]),
        ];

        Assert.True(Profiles.OffersNoProfile);
        Assert.Empty(Profiles.ServableTemplates);
    }

    [Fact]
    public void Describes_a_template_without_a_display_name_by_its_cn()
    {
        _catalog.CertificationAuthorities = [new CertificationAuthority("CONTOSO-CA", EnrollPermitted: true, [TestTemplates.Servable("Plain") with { DisplayName = string.Empty }])];

        Assert.Equal(new Profile("Plain", "Plain (ECDSA P-256)"), Assert.Single(Profiles.Offered));
    }

    [Fact]
    public void Describes_the_key_a_template_accepts_after_its_display_name()
    {
        // The key is the one thing a client's user must configure, and the directory is where they
        // look before finalization refuses the CSR (ADR 0060 on why the curve is exact).
        _catalog.CertificationAuthorities =
        [
            new CertificationAuthority(
                "CONTOSO-CA",
                EnrollPermitted: true,
                [
                    TestTemplates.Servable("AcmeWebServerRsa", algorithm: KeyAlgorithm.Rsa, minimumRsaKeySize: 3072) with { DisplayName = "ACME Web Server RSA" },
                    TestTemplates.Servable("AcmePostQuantum", algorithm: KeyAlgorithm.MlDsa65) with { DisplayName = "ACME Post-Quantum" },
                    TestTemplates.Servable("AcmeWebServer", algorithm: KeyAlgorithm.EcdsaP384) with { DisplayName = "ACME Web Server" },
                ]),
        ];

        Assert.Equal(
            [
                new Profile("AcmePostQuantum", "ACME Post-Quantum (ML-DSA-65)"),
                new Profile("AcmeWebServer", "ACME Web Server (ECDSA P-384)"),
                new Profile("AcmeWebServerRsa", "ACME Web Server RSA (RSA of at least 3072 bits)"),
            ],
            Profiles.Offered);
    }

    [Fact]
    public void Offers_nothing_from_an_empty_catalog()
    {
        Assert.True(Profiles.OffersNoProfile);
        Assert.Empty(Profiles.Offered);
        Assert.Empty(Profiles.ServableTemplates);
    }

    [Fact]
    public void Resolves_a_name_case_insensitively_to_the_template_as_the_catalog_spells_it()
    {
        _catalog.CertificationAuthorities = [new CertificationAuthority("CONTOSO-CA", EnrollPermitted: true, [TestTemplates.Servable("AcmeWebServer")])];

        ProfileResolution resolution = Profiles.Resolve("acmewebserver");

        Assert.True(resolution.IsServable);
        Assert.Equal("AcmeWebServer", resolution.Template.Name);
    }

    [Fact]
    public void Resolves_a_template_that_cannot_be_served_to_its_one_defect()
    {
        _catalog.CertificationAuthorities = [new CertificationAuthority("CONTOSO-CA", EnrollPermitted: true, [TestTemplates.Servable("Blocked") with { IsOfflineTemplate = false }])];

        ProfileResolution resolution = Profiles.Resolve("Blocked");

        Assert.True(resolution.IsKnown);
        Assert.False(resolution.IsServable);
        Assert.Equal(ServabilityDefect.NotOfflineTemplate, resolution.Defect);
    }

    [Fact]
    public void Resolves_a_name_nothing_carries_to_unknown()
    {
        _catalog.CertificationAuthorities = [new CertificationAuthority("CONTOSO-CA", EnrollPermitted: true, [TestTemplates.Servable("AcmeWebServer")])];

        ProfileResolution resolution = Profiles.Resolve("NoSuchTemplate");

        Assert.False(resolution.IsKnown);
        Assert.False(resolution.IsServable);
        Assert.Null(resolution.Template);
        Assert.Null(resolution.Defect);
    }

    [Fact]
    public void Names_every_Certification_Authority_publishing_a_template_in_catalog_order()
    {
        CertificateTemplate shared = TestTemplates.Servable("Shared");
        _catalog.CertificationAuthorities =
        [
            new CertificationAuthority("FABRIKAM-CA", EnrollPermitted: true, [shared]),
            new CertificationAuthority("NORTHWIND-CA", EnrollPermitted: true, [TestTemplates.Servable("Other")]),
            new CertificationAuthority("CONTOSO-CA", EnrollPermitted: true, [shared]),
        ];

        Assert.Equal(["FABRIKAM-CA", "CONTOSO-CA"], Profiles.PublishersOf(TestOids.For("shared")));
        Assert.Empty(Profiles.PublishersOf(TestOids.For("NoSuchTemplate")));
    }

    [Fact]
    public void A_template_stands_superseded_while_a_Servable_template_names_it()
    {
        // ADR 0062: the administrator's declaration, read off the successor.
        _catalog.CertificationAuthorities =
        [
            new CertificationAuthority("CONTOSO-CA", EnrollPermitted: true, [TestTemplates.Servable("Old"), TestTemplates.Servable("New").Superseding("old")]),
        ];

        TemplateStanding standing = StandingOf(TestOids.For("Old"));

        Assert.True(standing.MovesToSuccessor);
        Assert.Equal("Old", standing.Live!.Name);
        Assert.False(StandingOf(TestOids.For("New")).MovesToSuccessor);
    }

    [Fact]
    public void A_successor_that_is_not_Servable_supersedes_nothing()
    {
        // Advising a fleet to renew towards a template it cannot be issued from would send every
        // client into a refusal at once.
        _catalog.CertificationAuthorities =
        [
            new CertificationAuthority("CONTOSO-CA", EnrollPermitted: true, [TestTemplates.Servable("Old"), TestTemplates.Servable("New").Superseding("Old") with { EnrollPermitted = false }]),
            new CertificationAuthority("FABRIKAM-CA", EnrollPermitted: false, [TestTemplates.Servable("Newer").Superseding("Old")]),
        ];

        Assert.False(StandingOf(TestOids.For("Old")).MovesToSuccessor);
    }

    [Fact]
    public void A_template_that_is_no_longer_Servable_is_still_found_and_is_not_thereby_superseded()
    {
        // Losing Enroll looks the same as an outage; it is no signal (ADR 0012). The template is
        // still found, so that its Template Revision keeps counting.
        _catalog.CertificationAuthorities =
        [
            new CertificationAuthority("CONTOSO-CA", EnrollPermitted: true, [TestTemplates.Servable("Old", revision: 9) with { EnrollPermitted = false }]),
        ];

        TemplateStanding standing = StandingOf(TestOids.For("old"));

        Assert.Equal(9, standing.Live!.MajorRevision);
        Assert.False(standing.MovesToSuccessor);
    }

    [Fact]
    public void A_retired_template_published_nowhere_is_still_superseded_by_its_Servable_successor()
    {
        _catalog.CertificationAuthorities =
        [
            new CertificationAuthority("CONTOSO-CA", EnrollPermitted: true, [TestTemplates.Servable("New").Superseding("Old")]),
        ];

        Assert.Equal(new TemplateStanding(Live: null, MovesToSuccessor: true, RenewalSelected: true), StandingOf(TestOids.For("Old")));
    }

    [Fact]
    public void Only_a_template_that_names_another_supersedes_it_and_never_one_that_names_itself()
    {
        // Chains are not followed: C superseding B does not supersede what B names.
        _catalog.CertificationAuthorities =
        [
            new CertificationAuthority("CONTOSO-CA", EnrollPermitted: true, [TestTemplates.Servable("B").Superseding("A") with { EnrollPermitted = false }, TestTemplates.Servable("C").Superseding("B", "C")]),
        ];

        Assert.False(StandingOf(TestOids.For("A")).MovesToSuccessor);
        Assert.True(StandingOf(TestOids.For("B")).MovesToSuccessor);
        Assert.False(StandingOf(TestOids.For("C")).MovesToSuccessor);
    }

    [Fact]
    public void A_renewal_moves_to_the_successor_only_for_a_key_the_successor_accepts()
    {
        // ADR 0062: an ECDSA-only successor cannot take over an RSA client. Advising that client
        // would have it renew onto the Superseded Template again, and be advised again, every six
        // hours. The same template, for a request whose key the successor accepts, is advised.
        _catalog.CertificationAuthorities =
        [
            new CertificationAuthority("CONTOSO-CA", EnrollPermitted: true, [
                TestTemplates.Servable("AcmeWebRsa", algorithm: KeyAlgorithm.Rsa),
                TestTemplates.Servable("AcmeWebEc").Superseding("AcmeWebRsa"),
            ]),
        ];

        Assert.False(StandingOf(TestOids.For("AcmeWebRsa"), s_rsa2048).MovesToSuccessor);
        Assert.True(StandingOf(TestOids.For("AcmeWebRsa"), s_p256).MovesToSuccessor);
    }

    [Fact]
    public void A_renewal_under_a_named_Profile_stays_on_it_and_is_not_moved_by_supersession()
    {
        // The Order named the Superseded Template, and a renewal naming it is issued from it again:
        // its client has to be reconfigured, which advice cannot do.
        _catalog.CertificationAuthorities =
        [
            new CertificationAuthority("CONTOSO-CA", EnrollPermitted: true, [TestTemplates.Servable("Old"), TestTemplates.Servable("New").Superseding("Old")]),
        ];

        Assert.False(StandingOf(TestOids.For("Old"), profileNamed: true).MovesToSuccessor);
        Assert.True(StandingOf(TestOids.For("Old")).MovesToSuccessor);
    }

    [Fact]
    public void A_renewal_under_a_named_Profile_that_is_no_longer_Servable_is_not_moved_either()
    {
        // A named Profile has its own template as the only candidate; without it the renewal is
        // refused, and a refusal is not another template.
        _catalog.CertificationAuthorities =
        [
            new CertificationAuthority("CONTOSO-CA", EnrollPermitted: true, [TestTemplates.Servable("Old") with { EnrollPermitted = false }, TestTemplates.Servable("New").Superseding("Old")]),
        ];

        Assert.False(StandingOf(TestOids.For("Old"), profileNamed: true).MovesToSuccessor);
    }

    [Fact]
    public void A_renewal_is_selected_only_for_a_key_the_template_still_accepts_after_its_minimum_was_raised_in_place()
    {
        // ADR 0012: the question a Template Revision increment asks before advising anyone. RSA
        // 2048 holders of a template now asking for 3072 bits would be refused, named Profile or
        // not; a holder of a key the template still accepts would be issued.
        var rsa3072 = KeyShape.Recorded("1.2.840.113549.1.1.1", rsaKeySize: 3072);
        _catalog.CertificationAuthorities =
        [
            new CertificationAuthority("CONTOSO-CA", EnrollPermitted: true, [
                TestTemplates.Servable("AcmeWebRsa", revision: 8, algorithm: KeyAlgorithm.Rsa, minimumRsaKeySize: 3072),
            ]),
        ];

        TemplateStanding refused = StandingOf(TestOids.For("AcmeWebRsa"), s_rsa2048);

        Assert.Equal(8, refused.Live!.MajorRevision);
        Assert.False(refused.RenewalSelected);
        Assert.False(StandingOf(TestOids.For("AcmeWebRsa"), s_rsa2048, profileNamed: true).RenewalSelected);
        Assert.True(StandingOf(TestOids.For("AcmeWebRsa"), rsa3072).RenewalSelected);
        Assert.True(StandingOf(TestOids.For("AcmeWebRsa"), rsa3072, profileNamed: true).RenewalSelected);
    }

    [Fact]
    public void A_renewal_under_a_named_Profile_is_not_selected_while_the_template_is_not_Servable()
    {
        // Finalization offers a named Profile only while it is Servable, so a revision increment on
        // a template that lost Enroll advises nobody until it is served again.
        _catalog.CertificationAuthorities =
        [
            new CertificationAuthority("CONTOSO-CA", EnrollPermitted: true, [TestTemplates.Servable("AcmeWebServer") with { EnrollPermitted = false }]),
        ];

        TemplateStanding standing = StandingOf(TestOids.For("AcmeWebServer"), profileNamed: true);

        Assert.NotNull(standing.Live);
        Assert.False(standing.RenewalSelected);
    }

    [Fact]
    public void A_renewal_that_would_be_refused_as_ambiguous_is_not_moved()
    {
        // Two successors that both fit the request tie, and the renewal is refused with
        // ambiguousProfile: the holder is not advised to renew into that.
        _catalog.CertificationAuthorities =
        [
            new CertificationAuthority("CONTOSO-CA", EnrollPermitted: true, [
                TestTemplates.Servable("Old"),
                TestTemplates.Servable("NewA").Superseding("Old"),
                TestTemplates.Servable("NewB").Superseding("Old"),
            ]),
        ];

        Assert.False(StandingOf(TestOids.For("Old")).MovesToSuccessor);
    }

    [Fact]
    public void A_renewal_no_tier_matches_is_not_moved()
    {
        // The certificate was asked for with Client Authentication alone, which the successor does
        // not offer: once the Superseded Template drops out, nothing is left to issue it from.
        _catalog.CertificationAuthorities =
        [
            new CertificationAuthority("CONTOSO-CA", EnrollPermitted: true, [
                TestTemplates.Servable("Old", extendedKeyUsages: TestTemplates.ClientAuthentication),
                TestTemplates.Servable("New").Superseding("Old"),
            ]),
        ];

        Assert.False(StandingOf(TestOids.For("Old"), requestedExtendedKeyUsages: TestTemplates.ClientAuthentication).MovesToSuccessor);
    }

    private const string IkeIntermediate = "1.3.6.1.5.5.8.2.2";

    [Fact]
    public void A_successor_with_a_usage_set_the_request_is_not_served_by_leaves_its_holders_where_they_are()
    {
        // ADR 0062, the strand: the successor adds a usage, so a renewal for Server Authentication
        // stays on the Superseded Template, and its holders are not advised.
        _catalog.CertificationAuthorities =
        [
            new CertificationAuthority("CONTOSO-CA", EnrollPermitted: true, [
                TestTemplates.Servable("AcmeWeb"),
                TestTemplates.Servable("AcmeWeb2", extendedKeyUsages: [TestTemplates.ServerAuthentication, IkeIntermediate]).Superseding("AcmeWeb"),
            ]),
        ];

        Assert.False(StandingOf(TestOids.For("AcmeWeb")).MovesToSuccessor);
        Assert.False(StandingOf(TestOids.For("AcmeWeb"), requestedExtendedKeyUsages: TestTemplates.ServerAuthentication).MovesToSuccessor);
    }

    [Fact]
    public void A_successor_with_a_usage_set_the_request_is_not_served_by_diverts_no_holder_to_a_third_template()
    {
        // ADR 0062, the silent diversion: a template offering the other default set is next to it,
        // and the holders stay on the Superseded Template rather than being advised towards it.
        _catalog.CertificationAuthorities =
        [
            new CertificationAuthority("CONTOSO-CA", EnrollPermitted: true, [
                TestTemplates.Servable("AcmeWeb"),
                TestTemplates.Servable("AcmeWeb2", extendedKeyUsages: [TestTemplates.ServerAuthentication, IkeIntermediate]).Superseding("AcmeWeb"),
                TestTemplates.Servable("AcmeClientServer", extendedKeyUsages: [TestTemplates.ServerAuthentication, TestTemplates.ClientAuthentication]),
            ]),
        ];

        Assert.False(StandingOf(TestOids.For("AcmeWeb")).MovesToSuccessor);
    }

    [Fact]
    public void A_renewal_that_a_third_template_would_take_is_not_advised()
    {
        // #1062: the successor offers the other default set, and a third template offering exactly
        // Server Authentication sits in tier 1 beside the Superseded Template. It does not take the
        // Superseded Template's clients: the two tie, as without the successor, and the renewal
        // would be refused, so no holder is advised.
        _catalog.CertificationAuthorities =
        [
            new CertificationAuthority("CONTOSO-CA", EnrollPermitted: true, [
                TestTemplates.Servable("Old"),
                TestTemplates.Servable("New", extendedKeyUsages: [TestTemplates.ServerAuthentication, TestTemplates.ClientAuthentication]).Superseding("Old"),
                TestTemplates.Servable("Other"),
            ]),
        ];

        TemplateStanding standing = StandingOf(TestOids.For("Old"));

        Assert.False(standing.MovesToSuccessor);
        Assert.False(standing.RenewalSelected);
    }

    [Fact]
    public void A_renewal_whose_successor_would_tie_with_a_third_template_stays_on_the_Superseded_Template_and_is_not_advised()
    {
        // #1062: without the Superseded Template, its successor and a third template would tie in
        // tier 2, so it stays, and the renewal is issued from it again.
        _catalog.CertificationAuthorities =
        [
            new CertificationAuthority("CONTOSO-CA", EnrollPermitted: true, [
                TestTemplates.Servable("Old"),
                TestTemplates.Servable("New", extendedKeyUsages: [TestTemplates.ServerAuthentication, TestTemplates.ClientAuthentication]).Superseding("Old"),
                TestTemplates.Servable("Other", extendedKeyUsages: [TestTemplates.ServerAuthentication, TestTemplates.ClientAuthentication]),
            ]),
        ];

        TemplateStanding standing = StandingOf(TestOids.For("Old"));

        Assert.False(standing.MovesToSuccessor);
        Assert.True(standing.RenewalSelected);
    }

    [Fact]
    public void A_renewal_down_a_chain_is_advised_only_to_the_holders_of_the_template_the_last_member_names()
    {
        // Selection follows the chain to C, but renewal advice does not: C names B, not A (ADR 0062).
        _catalog.CertificationAuthorities =
        [
            new CertificationAuthority("CONTOSO-CA", EnrollPermitted: true, [
                TestTemplates.Servable("A"),
                TestTemplates.Servable("B", extendedKeyUsages: [TestTemplates.ServerAuthentication, TestTemplates.ClientAuthentication]).Superseding("A"),
                TestTemplates.Servable("C").Superseding("B"),
            ]),
        ];

        TemplateStanding a = StandingOf(TestOids.For("A"));

        Assert.False(a.MovesToSuccessor);
        Assert.True(a.RenewalSelected);
        Assert.True(StandingOf(TestOids.For("B")).MovesToSuccessor);
    }

    [Fact]
    public void A_successor_Servable_only_on_another_Certification_Authority_still_supersedes()
    {
        // #1062: supersession is forest-wide. The template is one directory object, whichever
        // Certification Authority serves it, and a renewal goes to the one that does.
        _catalog.CertificationAuthorities =
        [
            new CertificationAuthority("CONTOSO-CA", EnrollPermitted: true, [TestTemplates.Servable("Old")]),
            new CertificationAuthority("FABRIKAM-CA", EnrollPermitted: true, [TestTemplates.Servable("New").Superseding("Old")]),
        ];

        Assert.True(StandingOf(TestOids.For("Old")).MovesToSuccessor);
        Assert.Equal(["FABRIKAM-CA"], Profiles.PublishersOf(TestOids.For("New")));
        Assert.Equal(
            "New",
            CertificateTemplateSelection.Select(Profiles.ServableTemplates, s_p256, new HashSet<string>(StringComparer.Ordinal)).Template!.Name);
    }

    [Fact]
    public void A_successor_offering_the_other_default_set_still_moves_the_holders()
    {
        // The documented upgrade: Server and Client Authentication after Server Authentication alone.
        _catalog.CertificationAuthorities =
        [
            new CertificationAuthority("CONTOSO-CA", EnrollPermitted: true, [
                TestTemplates.Servable("Old"),
                TestTemplates.Servable("New", extendedKeyUsages: [TestTemplates.ServerAuthentication, TestTemplates.ClientAuthentication]).Superseding("Old"),
            ]),
        ];

        Assert.True(StandingOf(TestOids.For("Old")).MovesToSuccessor);
        Assert.True(StandingOf(TestOids.For("Old"), requestedExtendedKeyUsages: TestTemplates.ServerAuthentication).MovesToSuccessor);
    }

    [Fact]
    public void A_template_that_merely_fits_better_moves_no_one()
    {
        // The rule is limited to Superseded Templates: a newly published template that a renewal
        // of the same request would now land on, without naming the old one, advises no one.
        _catalog.CertificationAuthorities =
        [
            new CertificationAuthority("CONTOSO-CA", EnrollPermitted: true, [
                TestTemplates.Servable("Old", extendedKeyUsages: [TestTemplates.ServerAuthentication, TestTemplates.ClientAuthentication]),
                TestTemplates.Servable("Exact"),
            ]),
        ];

        Assert.False(StandingOf(TestOids.For("Old")).MovesToSuccessor);
    }

    [Fact]
    public void A_template_is_found_by_its_OID()
    {
        // ADR 0063: an Order remembers its template by OID, and finds it again by it.
        _catalog.CertificationAuthorities =
        [
            new CertificationAuthority("CONTOSO-CA", EnrollPermitted: true, [TestTemplates.Servable("AcmeWebServer")]),
        ];

        ProfileResolution resolution = Profiles.ResolveOid(TestOids.For("AcmeWebServer"));

        Assert.True(resolution.IsServable);
        Assert.Equal("AcmeWebServer", resolution.Template.Name);
        Assert.Equal(["CONTOSO-CA"], Profiles.PublishersOf(TestOids.For("AcmeWebServer")));
        Assert.Equal("AcmeWebServer", StandingOf(TestOids.For("AcmeWebServer")).Live!.Name);
    }

    [Fact]
    public void An_OID_is_found_with_the_defect_that_stops_its_template_or_not_at_all()
    {
        _catalog.CertificationAuthorities =
        [
            new CertificationAuthority("CONTOSO-CA", EnrollPermitted: true, [TestTemplates.Servable("Blocked") with { EnrollPermitted = false }]),
        ];

        Assert.Equal(ServabilityDefect.EnrollPermissionMissing, Profiles.ResolveOid(TestOids.For("Blocked")).Defect);
        Assert.False(Profiles.ResolveOid(TestOids.For("NoSuchTemplate")).IsKnown);
        Assert.False(Profiles.ResolveOid(string.Empty).IsKnown);
        Assert.Empty(Profiles.PublishersOf(string.Empty));
    }

    [Fact]
    public void A_template_whose_OID_another_shares_has_no_standing_since_its_certificates_cannot_be_placed()
    {
        CertificateTemplate first = TestTemplates.Servable("First", revision: 4) with { OidShared = true };
        _catalog.CertificationAuthorities =
        [
            new CertificationAuthority("CONTOSO-CA", EnrollPermitted: true, [first, TestTemplates.Servable("Second") with { Oid = first.Oid, OidShared = true }]),
        ];

        Assert.Null(StandingOf(first.Oid).Live);
        Assert.Equal(ServabilityDefect.CertificateTemplateOidShared, Profiles.ResolveOid(first.Oid).Defect);
    }
}
