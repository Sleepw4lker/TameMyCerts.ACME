using TameMyCerts.Acme.Domain.Directory;

namespace TameMyCerts.Acme.Domain.Tests.Directory;

/// <summary>
/// Which Published Templates became or ceased to be Servable between two views: the change in
/// attack surface that discovery makes without anyone touching this server, and that an incident
/// review will ask about (ADR 0009).
/// </summary>
public sealed class PublishedTemplateTransitionsTests
{
    private const string CaName = "CONTOSO-ISSUING-CA";

    private static CertificateTemplate Template(
        string name = "AcmeWebServer",
        bool enroll = true,
        bool isOfflineTemplate = true,
        bool managerApproval = false,
        int revision = 3) =>
        TestTemplates.Servable(name, revision) with
        {
            EnrollPermitted = enroll,
            IsOfflineTemplate = isOfflineTemplate,
            RequiresManagerApproval = managerApproval,
        };

    private static IReadOnlyList<CertificationAuthority> View(params CertificateTemplate[] templates) =>
        [new CertificationAuthority(CaName, EnrollPermitted: true, templates)];

    [Fact]
    public void Every_Servable_Published_Template_of_the_first_view_becomes_Servable_since_nothing_was_served_before()
    {
        IReadOnlyList<PublishedTemplateTransition> transitions = PublishedTemplateTransitions.Between(
            [],
            View(Template("Zeta"), Template("Alpha"), Template("Blocked", enroll: false)));

        Assert.Equal(
            [("Alpha", 3, (ServabilityDefect?)null), ("Zeta", 3, null)],
            transitions.Select(transition => (transition.Published.CertificateTemplateName, transition.TemplateRevision, transition.Defect)));
        Assert.All(transitions, transition => Assert.True(transition.BecameServable));
    }

    [Fact]
    public void A_Published_Template_first_seen_not_Servable_is_reported_with_its_defect_since_no_transition_ever_will_be()
    {
        IReadOnlyList<PublishedTemplateDefect> defects = PublishedTemplateTransitions.NewlyPublishedNotServable(
            [],
            View(Template("Zeta", enroll: false), Template("Alpha", managerApproval: true), Template("Served")));

        Assert.Equal(
            [("Alpha", ServabilityDefect.RequiresManagerApproval), ("Zeta", ServabilityDefect.EnrollPermissionMissing)],
            defects.Select(defect => (defect.Published.CertificateTemplateName, defect.Defect)));
        Assert.All(defects, defect => Assert.Equal(CaName, defect.Published.CertificationAuthorityName));
    }

    [Fact]
    public void A_Published_Template_the_earlier_view_already_held_is_not_newly_published_whatever_its_defect()
    {
        // Its defect changing is not news either: the view it belongs to is in the Readiness Report.
        Assert.Empty(PublishedTemplateTransitions.NewlyPublishedNotServable(
            View(Template("Blocked", enroll: false)),
            View(Template("Blocked", managerApproval: true))));
    }

    [Fact]
    public void An_unchanged_view_produces_no_transition()
    {
        IReadOnlyList<CertificationAuthority> view = View(Template(), Template("Blocked", managerApproval: false, isOfflineTemplate: false));

        Assert.Empty(PublishedTemplateTransitions.Between(view, view));
    }

    [Fact]
    public void A_Published_Template_gaining_Enroll_becomes_Servable_and_one_losing_it_ceases_with_the_reason()
    {
        IReadOnlyList<PublishedTemplateTransition> transitions = PublishedTemplateTransitions.Between(
            View(Template("Gains", enroll: false), Template("Loses")),
            View(Template("Gains"), Template("Loses", enroll: false)));

        Assert.Equal(2, transitions.Count);
        Assert.True(transitions[0].BecameServable);
        Assert.Equal("Gains", transitions[0].Published.CertificateTemplateName);
        Assert.Equal(ServabilityDefect.EnrollPermissionMissing, transitions[1].Defect);
        Assert.Equal("Loses", transitions[1].Published.CertificateTemplateName);
    }

    [Fact]
    public void A_Certification_Authority_losing_its_own_Enroll_permission_ceases_every_Servable_Published_Template_it_carries_and_regaining_it_restores_them()
    {
        // Maintenance mode: one change on the CA, one Audit Event per Published Template, with the
        // CA's permission as the reason whatever the templates say (ADR 0061).
        IReadOnlyList<CertificationAuthority> serving = View(Template("A"), Template("B"), Template("Blocked", enroll: false));
        IReadOnlyList<CertificationAuthority> maintenance =
            [new CertificationAuthority(CaName, EnrollPermitted: false, [Template("A"), Template("B"), Template("Blocked", enroll: false)])];

        IReadOnlyList<PublishedTemplateTransition> ceased = PublishedTemplateTransitions.Between(serving, maintenance);
        IReadOnlyList<PublishedTemplateTransition> restored = PublishedTemplateTransitions.Between(maintenance, serving);

        Assert.Equal(
            [("A", ServabilityDefect.CertificationAuthorityEnrollPermissionMissing), ("B", ServabilityDefect.CertificationAuthorityEnrollPermissionMissing)],
            ceased.Select(transition => (transition.Published.CertificateTemplateName, transition.Defect!.Value)));
        Assert.Equal(["A", "B"], restored.Select(transition => transition.Published.CertificateTemplateName));
        Assert.All(restored, transition => Assert.True(transition.BecameServable));
    }

    [Fact]
    public void A_defect_replacing_another_defect_is_not_a_transition()
    {
        Assert.Empty(PublishedTemplateTransitions.Between(
            View(Template(enroll: false)),
            View(Template(managerApproval: true))));
    }

    [Fact]
    public void A_Servable_Published_Template_that_disappears_ceases_with_the_defect_that_says_where_it_went()
    {
        IReadOnlyList<PublishedTemplateTransition> unpublished = PublishedTemplateTransitions.Between(
            View(Template(), Template("Kept")),
            View(Template("Kept")));
        IReadOnlyList<PublishedTemplateTransition> authorityGone = PublishedTemplateTransitions.Between(View(Template()), []);

        Assert.Equal(ServabilityDefect.CertificateTemplateNotPublished, Assert.Single(unpublished).Defect);
        Assert.Equal(ServabilityDefect.CertificationAuthorityNotFound, Assert.Single(authorityGone).Defect);
    }

    [Fact]
    public void A_Published_Template_that_disappears_while_not_Servable_was_never_reachable_and_is_not_reported()
    {
        Assert.Empty(PublishedTemplateTransitions.Between(View(Template(enroll: false)), []));
    }

    [Fact]
    public void Published_Templates_are_matched_case_insensitively_as_a_cn_is()
    {
        Assert.Empty(PublishedTemplateTransitions.Between(
            [new CertificationAuthority("contoso-issuing-ca", EnrollPermitted: true, [Template("acmewebserver")])],
            View(Template("AcmeWebServer"))));
    }

    [Fact]
    public void Transitions_are_ordered_by_Certification_Authority_then_Certificate_Template()
    {
        IReadOnlyList<PublishedTemplateTransition> transitions = PublishedTemplateTransitions.Between(
            [],
            [
                new CertificationAuthority("FABRIKAM-CA", EnrollPermitted: true, [Template("B"), Template("A")]),
                new CertificationAuthority("CONTOSO-CA", EnrollPermitted: true, [Template("Z")]),
            ]);

        Assert.Equal(
            [("CONTOSO-CA", "Z"), ("FABRIKAM-CA", "A"), ("FABRIKAM-CA", "B")],
            transitions.Select(transition => (transition.Published.CertificationAuthorityName, transition.Published.CertificateTemplateName)));
    }

    [Fact]
    public void Newly_published_templates_that_are_not_Servable_are_ordered_by_Certification_Authority_then_Certificate_Template()
    {
        IReadOnlyList<PublishedTemplateDefect> defects = PublishedTemplateTransitions.NewlyPublishedNotServable(
            [],
            [
                new CertificationAuthority("FABRIKAM-CA", EnrollPermitted: true, [Template("B", enroll: false), Template("A", enroll: false)]),
                new CertificationAuthority("CONTOSO-CA", EnrollPermitted: true, [Template("Z", enroll: false)]),
            ]);

        Assert.Equal(
            [("CONTOSO-CA", "Z"), ("FABRIKAM-CA", "A"), ("FABRIKAM-CA", "B")],
            defects.Select(defect => (defect.Published.CertificationAuthorityName, defect.Published.CertificateTemplateName)));
    }

    [Fact]
    public void Published_Templates_of_two_Certification_Authorities_are_not_merged_whatever_their_names_spell()
    {
        // The key joins the Certification Authority's name and the template's key with a line
        // break, which no name holds: without it, these two would share one key.
        CertificateTemplate spelledWithPrefix = Template("cn:Unidentifiable") with { OidShared = true };
        CertificateTemplate plain = Template("Unidentifiable") with { OidShared = true };

        IReadOnlyList<PublishedTemplateDefect> defects = PublishedTemplateTransitions.NewlyPublishedNotServable(
            [],
            [
                new CertificationAuthority("CONTOSO-CA", EnrollPermitted: true, [spelledWithPrefix]),
                new CertificationAuthority("CONTOSO-CAcn:", EnrollPermitted: true, [plain]),
            ]);

        Assert.Equal(
            [("CONTOSO-CA", "cn:Unidentifiable"), ("CONTOSO-CAcn:", "Unidentifiable")],
            defects.Select(defect => (defect.Published.CertificationAuthorityName, defect.Published.CertificateTemplateName)));
    }

    [Fact]
    public void A_transition_carries_the_template_OID()
    {
        PublishedTemplateTransition transition = Assert.Single(PublishedTemplateTransitions.Between([], View(Template())));

        Assert.Equal(TestOids.For("AcmeWebServer"), transition.Published.CertificateTemplateOid);
    }

    [Fact]
    public void A_template_that_cannot_be_told_apart_by_its_OID_is_not_merged()
    {
        CertificateTemplate first = Template("First") with { OidShared = true };
        CertificateTemplate second = Template("Second") with { Oid = first.Oid, OidShared = true };

        IReadOnlyList<PublishedTemplateDefect> defects = PublishedTemplateTransitions.NewlyPublishedNotServable([], View(first, second));

        Assert.Equal(
            [("First", ServabilityDefect.CertificateTemplateOidShared), ("Second", ServabilityDefect.CertificateTemplateOidShared)],
            defects.Select(defect => (defect.Published.CertificateTemplateName, defect.Defect)));
    }

    [Fact]
    public void A_template_deleted_and_created_again_under_its_name_is_another_template_since_its_OID_is_new()
    {
        // ADR 0063: the OID identifies the template. The old one ceased to be published, and the new
        // one, though it carries the same name, became Servable.
        CertificateTemplate recreated = Template() with { Oid = "1.3.6.1.4.1.311.21.8.1000.99" };

        IReadOnlyList<PublishedTemplateTransition> transitions = PublishedTemplateTransitions.Between(View(Template()), View(recreated));

        Assert.Equal(
            [(recreated.Oid, (ServabilityDefect?)null), (TestOids.For("AcmeWebServer"), ServabilityDefect.CertificateTemplateNotPublished)],
            transitions.Select(transition => (transition.Published.CertificateTemplateOid, transition.Defect)));
    }

    [Theory]
    [InlineData("oid:")]
    [InlineData("cn:")]
    public void A_template_keyed_by_its_name_is_not_merged_with_one_keyed_by_its_OID_whatever_the_name_spells(string spelling)
    {
        // A template that cannot be told apart by its OID is keyed by its name, the others by their
        // OID: the two kinds of key never meet, even when a name spells what the other key is.
        CertificateTemplate byOid = Template("Identifiable") with { Oid = spelling is "cn:" ? "cn:Unidentifiable" : "1.3.6.1.4.1.311.21.8.1000.7" };
        CertificateTemplate byName = Template(spelling is "cn:" ? "Unidentifiable" : "oid:1.3.6.1.4.1.311.21.8.1000.7") with { OidShared = true };

        IReadOnlyList<PublishedTemplateDefect> defects = PublishedTemplateTransitions.NewlyPublishedNotServable([], View(byName, byOid));

        Assert.Equal(byName.Name, Assert.Single(defects).Published.CertificateTemplateName);
    }
}
