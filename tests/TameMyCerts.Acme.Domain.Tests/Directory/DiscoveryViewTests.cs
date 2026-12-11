using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Ports;

namespace TameMyCerts.Acme.Domain.Tests.Directory;

/// <summary>
/// The Discovery View: every Published Template judged once, when the view is built, and everything
/// read with the view carried with it until it is replaced.
/// </summary>
public sealed class DiscoveryViewTests
{
    private static readonly DateTime s_now = new(2026, 12, 8, 12, 0, 0, DateTimeKind.Utc);

    [Fact]
    public void Each_Published_Template_is_judged_on_its_own_Certification_Authority_in_view_order()
    {
        CertificateTemplate shared = TestTemplates.Servable("Shared");
        CertificationAuthority serving = new("CONTOSO-CA", EnrollPermitted: true, [shared, TestTemplates.Servable("Manual") with { RequiresManagerApproval = true }]);
        CertificationAuthority maintenance = new("FABRIKAM-CA", EnrollPermitted: false, [shared]);

        DiscoveryView view = new([serving, maintenance], ExtendedKeyUsageNames.BuiltIn);

        Assert.Equal(
            [
                new JudgedPublishedTemplate(serving, shared, Defect: null),
                new JudgedPublishedTemplate(serving, serving.CertificateTemplates[1], ServabilityDefect.RequiresManagerApproval),
                new JudgedPublishedTemplate(maintenance, shared, ServabilityDefect.CertificationAuthorityEnrollPermissionMissing),
            ],
            view.PublishedTemplates);
        Assert.Equal(1, view.ServableCount);
        Assert.Equal(new PublishedTemplate("FABRIKAM-CA", "Shared", shared.Oid), view.PublishedTemplates[2].Published);
        Assert.False(view.PublishedTemplates[2].IsServable);
    }

    [Fact]
    public void A_template_is_Servable_through_each_Certification_Authority_that_serves_it_once()
    {
        CertificateTemplate shared = TestTemplates.Servable("Shared");
        DiscoveryView view = new(
            [
                new CertificationAuthority("CONTOSO-CA", EnrollPermitted: true, [shared]),
                new CertificationAuthority("FABRIKAM-CA", EnrollPermitted: false, [shared]),
                new CertificationAuthority("NORTHWIND-CA", EnrollPermitted: true, [shared]),
            ],
            ExtendedKeyUsageNames.BuiltIn);

        Assert.Equal(["CONTOSO-CA", "NORTHWIND-CA"], view.PublishersOf(shared.Oid));
        Assert.Empty(view.PublishersOf("1.2.3.4"));
        Assert.Equal([shared], view.ServableTemplates);
        Assert.Equal([Profile.Of(shared)], view.Offered);
        Assert.False(view.OffersNoProfile);
        Assert.Equal([shared.Name], view.SelectionTable.Entries.SelectMany(entry => entry.CertificateTemplates).Distinct());
    }

    [Fact]
    public void The_empty_view_has_read_nothing_and_offers_nothing()
    {
        DiscoveryView view = DiscoveryView.Empty;

        Assert.Empty(view.CertificationAuthorities);
        Assert.Empty(view.PublishedTemplates);
        Assert.True(view.OffersNoProfile);
        Assert.Null(view.LastRefreshedAt);
        Assert.Null(view.LastAttemptedAt);
        Assert.Null(view.RefreshFailure);
        Assert.Empty(view.RequestAgentCandidates);
        Assert.Null(view.RequestAgentStoreFailure);
        Assert.Same(ExtendedKeyUsageNames.BuiltIn, view.ExtendedKeyUsageNames);
    }

    [Fact]
    public void Judged_again_over_other_answers_a_view_keeps_everything_read_with_it()
    {
        CertificateTemplate template = TestTemplates.Servable();
        CertificationAuthority granting = new("CONTOSO-CA", EnrollPermitted: true, [template]);
        DateTimeOffset readAt = new(s_now, TimeSpan.Zero);
        ExtendedKeyUsageNames names = ExtendedKeyUsageNames.BuiltIn;
        DiscoveryView read = new([granting], names)
        {
            LastRefreshedAt = readAt,
            LastRefreshedTimestamp = 42,
            LastAttemptedAt = readAt,
            RefreshFailure = new DiscoveryRefreshFailure("unreachable", readAt),
            EnrollmentIdentityAccount = @"CONTOSO\ACME$",
            EnrollmentIdentitySid = "S-1-5-21-1-2-3-1104",
            EnrollmentIdentityUnresolved = "not resolved",
            RequestAgentCandidates = [Certificate(s_now.AddDays(30))],
            RequestAgentStoreFailure = "store unreadable",
        };

        DiscoveryView refused = read.Over([granting with { Refused = true }]);

        Assert.True(refused.OffersNoProfile);
        Assert.Equal(ServabilityDefect.CertificationAuthorityEnrollPermissionMissing, Assert.Single(refused.PublishedTemplates).Defect);
        Assert.False(read.OffersNoProfile);
        Assert.Same(names, refused.ExtendedKeyUsageNames);
        Assert.Equal(read.LastRefreshedAt, refused.LastRefreshedAt);
        Assert.Equal(read.LastRefreshedTimestamp, refused.LastRefreshedTimestamp);
        Assert.Equal(read.LastAttemptedAt, refused.LastAttemptedAt);
        Assert.Same(read.RefreshFailure, refused.RefreshFailure);
        Assert.Equal(read.EnrollmentIdentityAccount, refused.EnrollmentIdentityAccount);
        Assert.Equal(read.EnrollmentIdentitySid, refused.EnrollmentIdentitySid);
        Assert.Equal(read.EnrollmentIdentityUnresolved, refused.EnrollmentIdentityUnresolved);
        Assert.Same(read.RequestAgentCandidates, refused.RequestAgentCandidates);
        Assert.Equal(read.RequestAgentStoreFailure, refused.RequestAgentStoreFailure);
    }

    [Fact]
    public void A_catalog_that_keeps_no_view_is_judged_afresh_from_what_it_holds()
    {
        CertificateTemplate template = TestTemplates.Servable();
        Fakes.FakeCertificationAuthorityCatalog catalog = new();
        ICertificationAuthorityCatalog port = catalog;

        Assert.True(port.DiscoveryView.OffersNoProfile);

        catalog.CertificationAuthorities = [new CertificationAuthority("CONTOSO-CA", EnrollPermitted: true, [template])];

        Assert.Equal([template], port.DiscoveryView.ServableTemplates);
    }

    [Fact]
    public void A_Request_Agent_Certificate_in_use_is_expiring_from_the_warning_before_its_expiry_on()
    {
        var warning = TimeSpan.FromDays(14);
        RequestAgentCertificateChoice choice = new(Certificate(s_now.AddDays(14)), NewerWithUnreadableKey: null, IssuancePoliciesUnmet: false);

        Assert.True(choice.IsExpiringWithin(s_now, warning));
        Assert.False(choice.IsExpiringWithin(s_now.AddTicks(-1), warning));
        Assert.True(choice.IsExpiringWithin(s_now.AddDays(15), warning));
        Assert.False(RequestAgentCertificateChoice.None.IsExpiringWithin(s_now, warning));
    }

    private static RequestAgentCertificate Certificate(DateTime notAfter) =>
        new(
            "0123456789ABCDEF0123456789ABCDEF01234567",
            notAfter.AddYears(-1),
            notAfter,
            new HashSet<string>(StringComparer.Ordinal) { RequestAgentCertificateSelection.CertificateRequestAgentPolicy },
            new HashSet<string>(StringComparer.Ordinal),
            PermitsDigitalSignature: true,
            PrivateKeyAccessible: true);
}
