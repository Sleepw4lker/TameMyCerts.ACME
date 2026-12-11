using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Domain.Tests.Issuance;

/// <summary>
/// Which Request Agent Certificate signs, out of what the host holds.
/// </summary>
public sealed class RequestAgentCertificateSelectionTests
{
    private const string Agent = RequestAgentCertificateSelection.CertificateRequestAgentPolicy;
    private const string ServerAuthentication = "1.3.6.1.5.5.7.3.1";

    // Issuance policies as a forest's OID container names them: High and Medium Assurance.
    private const string HighAssurance = "1.3.6.1.4.1.311.21.8.1.2.3.4.5.6.402";
    private const string MediumAssurance = "1.3.6.1.4.1.311.21.8.1.2.3.4.5.6.401";

    private static readonly DateTime s_now = new(2026, 3, 1, 12, 0, 0, DateTimeKind.Utc);

    private static readonly IReadOnlySet<string> s_nothingRequired = new HashSet<string>(StringComparer.Ordinal);

    private static RequestAgentCertificate Candidate(
        string thumbprint,
        DateTime? notBefore = null,
        DateTime? notAfter = null,
        IEnumerable<string>? policies = null,
        bool permitsDigitalSignature = true,
        bool privateKeyAccessible = true,
        IEnumerable<string>? issuancePolicies = null) =>
        new(
            thumbprint,
            notBefore ?? s_now.AddYears(-1),
            notAfter ?? s_now.AddYears(1),
            new HashSet<string>(policies ?? [Agent], StringComparer.Ordinal),
            new HashSet<string>(issuancePolicies ?? [], StringComparer.Ordinal),
            permitsDigitalSignature,
            privateKeyAccessible);

    private static RequestAgentCertificateChoice Choose(
        IReadOnlyList<RequestAgentCertificate> candidates,
        params string[] required) =>
        RequestAgentCertificateSelection.Choose(
            candidates,
            required.Length is 0 ? s_nothingRequired : new HashSet<string>(required, StringComparer.Ordinal),
            s_nothingRequired,
            s_now);

    private static RequestAgentCertificateChoice ChooseDemandingIssuancePolicies(
        IReadOnlyList<RequestAgentCertificate> candidates,
        params string[] requiredIssuancePolicies) =>
        RequestAgentCertificateSelection.Choose(
            candidates,
            s_nothingRequired,
            new HashSet<string>(requiredIssuancePolicies, StringComparer.Ordinal),
            s_now);

    [Fact]
    public void A_certificate_must_carry_every_issuance_policy_the_Certificate_Template_demands()
    {
        RequestAgentCertificate carriesBoth = Candidate("AAAA", issuancePolicies: [HighAssurance, MediumAssurance]);
        RequestAgentCertificate carriesOne = Candidate("BBBB", notBefore: s_now.AddDays(-1), issuancePolicies: [HighAssurance]);

        RequestAgentCertificateChoice choice = ChooseDemandingIssuancePolicies([carriesBoth, carriesOne], HighAssurance, MediumAssurance);

        Assert.Equal("AAAA", choice.Selected?.Thumbprint);
        Assert.False(choice.IssuancePoliciesUnmet);
    }

    [Fact]
    public void A_newer_certificate_without_the_issuance_policy_does_not_displace_an_older_one_carrying_it()
    {
        // Two certificates, the newer re-enrolled from a template that issues no policy: the newest
        // wins only among those the Certification Authority would accept.
        RequestAgentCertificateChoice choice = ChooseDemandingIssuancePolicies(
        [
            Candidate("OLDER", notBefore: s_now.AddDays(-100), issuancePolicies: [HighAssurance]),
            Candidate("NEWER", notBefore: s_now.AddDays(-1)),
        ],
            HighAssurance);

        Assert.Equal("OLDER", choice.Selected?.Thumbprint);
        Assert.Null(choice.NewerWithUnreadableKey);
        Assert.False(choice.IssuancePoliciesUnmet);
    }

    [Fact]
    public void A_store_whose_certificates_lack_the_issuance_policy_selects_nothing_and_says_that_is_why()
    {
        RequestAgentCertificateChoice choice = ChooseDemandingIssuancePolicies(
            [Candidate("AAAA", issuancePolicies: [MediumAssurance])],
            HighAssurance);

        Assert.Null(choice.Selected);
        Assert.Null(choice.NewerWithUnreadableKey);
        Assert.True(choice.IssuancePoliciesUnmet);
    }

    [Fact]
    public void A_certificate_carrying_anyPolicy_is_not_taken_to_carry_a_specific_issuance_policy()
    {
        // Whether the Certification Authority accepts All Issuance Policies in place of a named one
        // is not stated and has not been seen; selecting on a guess would fail at finalize.
        RequestAgentCertificateChoice choice = ChooseDemandingIssuancePolicies(
            [Candidate("AAAA", issuancePolicies: [CertificatePolicies.AnyPolicy])],
            HighAssurance);

        Assert.Null(choice.Selected);
        Assert.True(choice.IssuancePoliciesUnmet);
    }

    [Fact]
    public void A_certificate_carrying_the_issuance_policy_whose_key_cannot_be_read_is_reported_as_that()
    {
        // The policy is there; the key is the problem, and the newer-certificate report names it.
        RequestAgentCertificateChoice choice = ChooseDemandingIssuancePolicies(
        [
            Candidate("CARRIES", notBefore: s_now.AddDays(-1), privateKeyAccessible: false, issuancePolicies: [HighAssurance]),
            Candidate("LACKS", notBefore: s_now.AddDays(-100)),
        ],
            HighAssurance);

        Assert.Null(choice.Selected);
        Assert.Equal("CARRIES", choice.NewerWithUnreadableKey?.Thumbprint);
        Assert.False(choice.IssuancePoliciesUnmet);
    }

    [Fact]
    public void A_certificate_lacking_the_issuance_policy_whose_key_cannot_be_read_either_is_not_blamed_on_the_policy()
    {
        // It could not have signed with or without the policy, so the policy is not the reason.
        RequestAgentCertificateChoice choice = ChooseDemandingIssuancePolicies(
            [Candidate("AAAA", privateKeyAccessible: false)],
            HighAssurance);

        Assert.Null(choice.Selected);
        Assert.False(choice.IssuancePoliciesUnmet);
    }

    [Fact]
    public void A_certificate_otherwise_ineligible_is_not_blamed_on_the_issuance_policy()
    {
        RequestAgentCertificateChoice choice = ChooseDemandingIssuancePolicies(
            [Candidate("TLSCERT", policies: [ServerAuthentication])],
            HighAssurance);

        Assert.Null(choice.Selected);
        Assert.False(choice.IssuancePoliciesUnmet);
    }

    [Fact]
    public void Issuance_policies_a_certificate_carries_beyond_those_demanded_do_not_matter()
    {
        Assert.Equal(
            "AAAA",
            Choose([Candidate("AAAA", issuancePolicies: [HighAssurance])]).Selected?.Thumbprint);
    }

    [Fact]
    public void A_store_holding_nothing_yields_no_Request_Agent_Certificate_and_nothing_to_report()
    {
        RequestAgentCertificateChoice choice = Choose([]);

        Assert.Null(choice.Selected);
        Assert.Null(choice.NewerWithUnreadableKey);
    }

    [Fact]
    public void A_certificate_carrying_the_Certificate_Request_Agent_policy_with_a_readable_key_is_selected()
    {
        RequestAgentCertificateChoice choice = Choose([Candidate("AAAA")]);

        Assert.Equal("AAAA", choice.Selected?.Thumbprint);
        Assert.Null(choice.NewerWithUnreadableKey);
    }

    [Fact]
    public void A_certificate_that_does_not_say_it_is_a_Request_Agent_Certificate_is_not_one()
    {
        // No Certificate Request Agent policy: the floor the search always applies, so that a
        // template naming no application policy cannot pull in the host's own TLS certificate.
        RequestAgentCertificateChoice choice = Choose([Candidate("AAAA", policies: [ServerAuthentication])]);

        Assert.Null(choice.Selected);
    }

    [Fact]
    public void A_certificate_whose_key_usage_forbids_signing_is_not_selected()
    {
        RequestAgentCertificateChoice choice = Choose([Candidate("AAAA", permitsDigitalSignature: false)]);

        Assert.Null(choice.Selected);
    }

    [Theory]
    [InlineData(-10, -5)]
    [InlineData(5, 10)]
    public void A_certificate_outside_its_validity_period_is_not_selected(int notBeforeDays, int notAfterDays)
    {
        RequestAgentCertificateChoice choice = Choose(
            [Candidate("AAAA", notBefore: s_now.AddDays(notBeforeDays), notAfter: s_now.AddDays(notAfterDays))]);

        Assert.Null(choice.Selected);
    }

    [Fact]
    public void A_certificate_valid_at_the_very_edges_of_its_period_is_still_selected()
    {
        Assert.NotNull(Choose([Candidate("AAAA", notBefore: s_now)]).Selected);
        Assert.NotNull(Choose([Candidate("BBBB", notAfter: s_now)]).Selected);
    }

    [Fact]
    public void A_certificate_must_carry_every_application_policy_the_Certificate_Template_demands()
    {
        RequestAgentCertificate carriesBoth = Candidate("AAAA", policies: [Agent, ServerAuthentication]);
        RequestAgentCertificate carriesOnlyTheFloor = Candidate("BBBB");

        Assert.Equal("AAAA", Choose([carriesBoth, carriesOnlyTheFloor], ServerAuthentication).Selected?.Thumbprint);
        Assert.Null(Choose([carriesOnlyTheFloor], ServerAuthentication).Selected);
    }

    [Fact]
    public void The_newest_eligible_certificate_signs_so_that_a_renewal_is_picked_up_on_its_own()
    {
        RequestAgentCertificateChoice choice = Choose(
        [
            Candidate("OLD", notBefore: s_now.AddDays(-100)),
            Candidate("NEW", notBefore: s_now.AddDays(-1)),
            Candidate("MIDDLE", notBefore: s_now.AddDays(-50)),
        ]);

        Assert.Equal("NEW", choice.Selected?.Thumbprint);
    }

    [Fact]
    public void Two_certificates_issued_at_the_same_moment_are_ordered_by_the_longer_validity_then_the_thumbprint()
    {
        DateTime issued = s_now.AddDays(-1);

        Assert.Equal(
            "LONGER",
            Choose(
            [
                Candidate("SHORTER", notBefore: issued, notAfter: s_now.AddDays(30)),
                Candidate("LONGER", notBefore: issued, notAfter: s_now.AddDays(60)),
            ]).Selected?.Thumbprint);

        // Alike in every way that matters: the order is still total, because two nodes of one
        // deployment read the same store and must sign with the same certificate.
        Assert.Equal(
            "AAAA",
            Choose([Candidate("BBBB", notBefore: issued), Candidate("AAAA", notBefore: issued)]).Selected?.Thumbprint);
    }

    [Fact]
    public void A_certificate_whose_private_key_cannot_be_read_is_passed_over_for_the_older_one_that_can()
    {
        // What an autoenrolled renewal looks like: the new certificate is in the store, its key
        // permissions were rebuilt from the Certificate Template, and this identity was left out.
        RequestAgentCertificateChoice choice = Choose(
        [
            Candidate("OLD", notBefore: s_now.AddDays(-100)),
            Candidate("RENEWED", notBefore: s_now.AddDays(-1), privateKeyAccessible: false),
        ]);

        Assert.Equal("OLD", choice.Selected?.Thumbprint);
        Assert.Equal("RENEWED", choice.NewerWithUnreadableKey?.Thumbprint);
    }

    [Fact]
    public void A_certificate_with_an_unreadable_key_is_reported_even_when_it_is_the_only_one_there()
    {
        RequestAgentCertificateChoice choice = Choose([Candidate("AAAA", privateKeyAccessible: false)]);

        Assert.Null(choice.Selected);
        Assert.Equal("AAAA", choice.NewerWithUnreadableKey?.Thumbprint);
    }

    [Fact]
    public void A_certificate_with_an_unreadable_key_older_than_the_one_in_use_is_not_reported()
    {
        // Nothing to act on: it is behind the certificate that signs, so losing it changes nothing.
        RequestAgentCertificateChoice choice = Choose(
        [
            Candidate("OLD", notBefore: s_now.AddDays(-100), privateKeyAccessible: false),
            Candidate("CURRENT", notBefore: s_now.AddDays(-1)),
        ]);

        Assert.Equal("CURRENT", choice.Selected?.Thumbprint);
        Assert.Null(choice.NewerWithUnreadableKey);
    }

    [Fact]
    public void An_ineligible_certificate_is_never_reported_as_held_back_by_its_key()
    {
        // Expired, so not a candidate at all: its key is beside the point and saying anything
        // about it would send an administrator after the wrong certificate.
        RequestAgentCertificateChoice choice = Choose(
        [
            Candidate("EXPIRED", notBefore: s_now.AddDays(-100), notAfter: s_now.AddDays(-1), privateKeyAccessible: false),
        ]);

        Assert.Null(choice.Selected);
        Assert.Null(choice.NewerWithUnreadableKey);
    }
}
