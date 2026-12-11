using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Renewal;
using TameMyCerts.Acme.Domain.Tests.Directory;

namespace TameMyCerts.Acme.Domain.Tests.Renewal;

/// <summary>
/// The Renewal Window (ADR 0012): on the schedule fixed at issuance from the Certificate
/// Template's Renewal Period and the certificate's real lifetime (ADR 0012) while its Template
/// Revision stands, brought forward to now when the revision has moved on, and in the past once
/// the certificate is revoked.
/// </summary>
public sealed class RenewalWindowTests
{
    private static readonly DateTime s_issuedAt = new(2026, 3, 1, 12, 0, 0, DateTimeKind.Utc);
    private static readonly DateTime s_notAfter = s_issuedAt.AddYears(1);
    private static readonly DateTime s_now = s_issuedAt.AddDays(30);
    private static readonly TimeSpan s_sixWeeks = TimeSpan.FromDays(42);
    private static readonly TemplateStanding s_inNoView = new(Live: null, MovesToSuccessor: false, RenewalSelected: false);

    private static IssuanceRecord Record(int templateRevision = 100, TimeSpan? overlapPeriod = null) => new()
    {
        Id = "cert-1",
        OrderId = "order-1",
        AccountId = "account-1",
        CertificationAuthorityName = "CONTOSO-ISSUING-CA",
        Identifiers = "dns:www.example.test",
        IdentifierSetHash = "set",
        CertificateTemplateName = "AcmeWebServer",
        CertificateTemplateOid = "1.3.6.1.4.1.311.21.8.1000.1",
        TemplateRevision = templateRevision,
        TemplateOverlapPeriod = overlapPeriod ?? s_sixWeeks,
        RenewalWindowOpensAtUtc = RenewalWindow.ScheduledStart(s_issuedAt, s_notAfter, overlapPeriod ?? s_sixWeeks),
        KeyAlgorithmOid = "1.2.840.10045.2.1 on curve 1.2.840.10045.3.1.7",
        RsaKeySize = 0,
        RequestedExtendedKeyUsages = "",
        ProfileNamed = false,
        ConfigurationString = "ca.example.test\\CONTOSO-ISSUING-CA",
        RequestId = 4711,
        SerialNumber = "01",
        IssuerKeyIdentifier = "AB",
        CertificateThumbprint = "CD",
        CsrHash = "ef",
        IssuedAtUtc = s_issuedAt,
        NotAfterUtc = s_notAfter,
    };

    private static TemplateStanding Standing(int majorRevision = 100, TimeSpan? overlapPeriod = null, bool superseded = false, bool renewalSelected = true) =>
        new(TestTemplates.Servable("AcmeWebServer", majorRevision) with { OverlapPeriod = overlapPeriod ?? s_sixWeeks }, superseded, renewalSelected);

    [Fact]
    public void Opens_when_the_overlap_period_begins_and_closes_six_hours_later_while_the_Template_Revision_stands()
    {
        // Autoenrollment renews once less than the overlap period of lifetime remains; the window
        // is the first six hours of that period, so that a client's random pick lands early in it.
        var window = RenewalWindow.For(Record(), Standing(), s_now);

        Assert.Equal(s_notAfter - s_sixWeeks, window.StartUtc);
        Assert.Equal(s_notAfter - s_sixWeeks + TimeSpan.FromHours(6), window.EndUtc);
    }

    [Fact]
    public void Keeps_the_window_fixed_at_issuance_when_the_Renewal_Period_is_changed_afterwards()
    {
        // The PKI administrator set the Renewal Period for the certificates the template issues
        // from then on. Holders of earlier certificates are told to renew sooner by Reenroll All
        // Certificate Holders, not by an edit that would move every window at once (ADR 0012).
        var window = RenewalWindow.For(
            Record(overlapPeriod: s_sixWeeks),
            Standing(overlapPeriod: TimeSpan.FromDays(90)),
            s_now);

        Assert.Equal(s_notAfter - s_sixWeeks, window.StartUtc);
    }

    [Fact]
    public void Never_closes_after_expiry_when_the_overlap_period_is_shorter_than_six_hours()
    {
        // A window ending after the certificate does would tell a client it may renew too late.
        // The window is then the last six hours of the certificate's life.
        var window = RenewalWindow.For(
            Record(overlapPeriod: TimeSpan.FromHours(1)),
            Standing(overlapPeriod: TimeSpan.FromHours(1)),
            s_now);

        Assert.Equal(s_notAfter.AddHours(-6), window.StartUtc);
        Assert.Equal(s_notAfter, window.EndUtc);
    }

    [Fact]
    public void A_template_that_states_no_Renewal_Period_opens_the_window_six_hours_before_expiry()
    {
        // Discovery keeps "unusable" apart from "zero" for the Readiness Report; the window does not.
        CertificateTemplate template = TestTemplates.Servable("AcmeWebServer", 100) with { OverlapPeriod = null };

        Assert.Equal(TimeSpan.Zero, template.RenewalPeriod);
        Assert.Equal(s_notAfter.AddHours(-6), RenewalWindow.ScheduledStart(s_issuedAt, s_notAfter, template.RenewalPeriod));
    }

    [Fact]
    public void A_template_that_states_a_Renewal_Period_opens_the_window_that_long_before_expiry()
    {
        CertificateTemplate template = TestTemplates.Servable("AcmeWebServer", 100) with { OverlapPeriod = s_sixWeeks };

        Assert.Equal(s_sixWeeks, template.RenewalPeriod);
        Assert.Equal(s_notAfter - s_sixWeeks, RenewalWindow.ScheduledStart(s_issuedAt, s_notAfter, template.RenewalPeriod));
    }

    [Fact]
    public void A_certificate_whose_life_is_far_longer_than_the_Renewal_Period_opens_one_Renewal_Period_before_expiry()
    {
        // A year with six weeks: half the year lies well before that, so nothing moves.
        Assert.Equal(s_notAfter - s_sixWeeks, RenewalWindow.ScheduledStart(s_issuedAt, s_notAfter, s_sixWeeks));
    }

    [Fact]
    public void A_ninety_day_certificate_with_a_six_week_Renewal_Period_keeps_the_Renewal_Period_the_administrator_set()
    {
        // One Renewal Period before expiry is day 48, half the life is day 45: the template's own
        // value stands, as it does for every template whose Renewal Period is at most half its validity.
        DateTime notAfter = s_issuedAt.AddDays(90);

        Assert.Equal(s_issuedAt.AddDays(48), RenewalWindow.ScheduledStart(s_issuedAt, notAfter, s_sixWeeks));
    }

    [Fact]
    public void A_certificate_the_Certification_Authority_truncated_below_the_Renewal_Period_opens_halfway_through_its_life()
    {
        // The CA's own certificate has four weeks left, so a template with a year's validity and a
        // six-week Renewal Period yields a four-week certificate. One Renewal Period before expiry
        // lies before issuance: every run would renew, and every renewal be truncated the same way.
        DateTime notAfter = s_issuedAt.AddDays(28);

        DateTime start = RenewalWindow.ScheduledStart(s_issuedAt, notAfter, s_sixWeeks);

        Assert.Equal(s_issuedAt.AddDays(14), start);
        Assert.True(start > s_issuedAt);
        Assert.True(start + RenewalWindow.Spread < notAfter);
    }

    [Fact]
    public void A_certificate_whose_Renewal_Period_is_more_than_half_its_life_opens_halfway_through_it()
    {
        // Thirty days with three weeks: one Renewal Period before expiry is day 9, half is day 15.
        DateTime notAfter = s_issuedAt.AddDays(30);

        Assert.Equal(s_issuedAt.AddDays(15), RenewalWindow.ScheduledStart(s_issuedAt, notAfter, TimeSpan.FromDays(21)));
    }

    [Fact]
    public void A_certificate_living_a_day_opens_its_window_halfway_through_it()
    {
        // Half a day plus the spread still ends six hours before expiry.
        DateTime notAfter = s_issuedAt.AddDays(1);

        Assert.Equal(s_issuedAt.AddHours(12), RenewalWindow.ScheduledStart(s_issuedAt, notAfter, s_sixWeeks));
    }

    [Fact]
    public void A_certificate_living_less_than_twelve_hours_opens_its_window_in_its_last_six_hours()
    {
        // Half of ten hours plus the spread would end after expiry; the window never does.
        DateTime notAfter = s_issuedAt.AddHours(10);

        Assert.Equal(notAfter.AddHours(-6), RenewalWindow.ScheduledStart(s_issuedAt, notAfter, s_sixWeeks));
    }

    /// <summary>
    /// The worked examples in the User Guide (renewal-information.md, "When a certificate renews"),
    /// row by row, so that the table cannot drift from the code: real lifetime, Renewal Period and
    /// where the window opens, in hours after issuance.
    /// </summary>
    [Theory]
    [InlineData(365 * 24, 42 * 24, 323 * 24)] // 1 year, 6 weeks: 6 weeks before expiry, the Renewal Period
    [InlineData(90 * 24, 42 * 24, 48 * 24)] // 90 days, 6 weeks: day 48, the Renewal Period (42 <= 45)
    [InlineData(90 * 24, 60 * 24, 45 * 24)] // 90 days, 60 days: day 45, half the lifetime
    [InlineData(30 * 24, 21 * 24, 15 * 24)] // 30 days, 3 weeks: day 15, half the lifetime
    [InlineData(28 * 24, 42 * 24, 14 * 24)] // truncated to 28 days, 6 weeks: day 14, half the lifetime
    [InlineData(24, 42 * 24, 12)] // 1 day: 12 hours, half the lifetime
    [InlineData(10, 42 * 24, 4)] // 10 hours: the last 6 hours, never closing after expiry
    public void The_worked_examples_of_the_User_Guide_hold(int lifetimeHours, int renewalPeriodHours, int opensAfterHours)
    {
        DateTime notAfter = s_issuedAt.AddHours(lifetimeHours);

        DateTime start = RenewalWindow.ScheduledStart(s_issuedAt, notAfter, TimeSpan.FromHours(renewalPeriodHours));

        Assert.Equal(s_issuedAt.AddHours(opensAfterHours), start);
    }

    [Fact]
    public void Half_the_lifetime_is_counted_in_whole_ticks_rounded_up()
    {
        DateTime notAfter = s_issuedAt.AddTicks(TimeSpan.TicksPerDay * 10 + 3);

        Assert.Equal(s_issuedAt.AddTicks(TimeSpan.TicksPerDay * 5 + 2), RenewalWindow.ScheduledStart(s_issuedAt, notAfter, s_sixWeeks));
    }

    [Theory]
    [InlineData(long.MaxValue)]
    [InlineData(3_153_600_000_000_000_000)] // ten thousand years of 365 days
    public void A_Renewal_Period_reaching_back_past_the_first_date_there_is_opens_the_window_halfway_through_the_lifetime(long renewalPeriodTicks)
    {
        // pKIOverlapPeriod is whatever an administrator wrote into the directory. One Renewal
        // Period before expiry is then before 0001-01-01; half the lifetime is later than that,
        // so it is where the window opens, as for any Renewal Period longer than half the life.
        long lifetime = (s_notAfter - s_issuedAt).Ticks;

        DateTime start = RenewalWindow.ScheduledStart(s_issuedAt, s_notAfter, TimeSpan.FromTicks(renewalPeriodTicks));

        Assert.Equal(s_issuedAt.AddTicks(lifetime - (lifetime / 2)), start);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(long.MinValue)]
    public void A_Renewal_Period_below_zero_opens_the_window_six_hours_before_expiry(long renewalPeriodTicks)
    {
        // As short as no Renewal Period at all; however far below zero, nothing is worked out
        // from it that would fall after the last date there is.
        DateTime start = RenewalWindow.ScheduledStart(s_issuedAt, s_notAfter, TimeSpan.FromTicks(renewalPeriodTicks));

        Assert.Equal(s_notAfter - RenewalWindow.Spread, start);
    }

    [Fact]
    public void Opens_now_and_closes_six_hours_later_when_the_live_Template_Revision_exceeds_the_recorded_one()
    {
        // The same signal that makes autoenrollment re-enroll. Six hours wide so that clients, which
        // pick a random point inside the window, spread themselves rather than stampede the CA.
        var window = RenewalWindow.For(Record(templateRevision: 100), Standing(majorRevision: 101), s_now);

        Assert.Equal(s_now, window.StartUtc);
        Assert.Equal(s_now.AddHours(6), window.EndUtc);
    }

    [Fact]
    public void Keeps_the_template_s_schedule_when_the_Template_Revision_moved_on_but_a_renewal_of_the_same_request_would_be_refused()
    {
        // ADR 0012: a template whose minimum key size was raised in place refuses the key its
        // holders were issued for. Advising them would send every one of them into that refusal
        // within six hours; they keep their schedule instead.
        IssuanceRecord record = Record(templateRevision: 100);

        var window = RenewalWindow.For(record, Standing(majorRevision: 101, renewalSelected: false), s_now);

        Assert.False(record.IsStale(Standing(majorRevision: 101, renewalSelected: false)));
        Assert.Equal(s_notAfter - s_sixWeeks, window.StartUtc);
        Assert.Equal(s_notAfter - s_sixWeeks + TimeSpan.FromHours(6), window.EndUtc);
    }

    [Fact]
    public void Keeps_the_window_where_renewal_was_first_advised_rather_than_sliding_it_with_each_query()
    {
        // A client picks a random point in the window and waits for it. A window that opened afresh
        // at every query would keep that point ahead of the client forever.
        IssuanceRecord record = Record(templateRevision: 100);
        DateTime firstAdvised = s_now.AddHours(-4);
        Assert.True(record.AdviseRenewal(firstAdvised));
        Assert.False(record.AdviseRenewal(s_now));

        var window = RenewalWindow.For(record, Standing(majorRevision: 101), s_now);

        Assert.Equal(firstAdvised, window.StartUtc);
        Assert.Equal(firstAdvised.AddHours(6), window.EndUtc);
    }

    [Fact]
    public void Treats_a_live_Template_Revision_below_the_recorded_one_as_unchanged()
    {
        // A template restored from a backup carries an older revision. That says nothing about the
        // certificates issued since; only an increment is ADCS's signal to replace them.
        var window = RenewalWindow.For(Record(templateRevision: 100), Standing(majorRevision: 99), s_now);

        Assert.Equal(s_notAfter - s_sixWeeks, window.StartUtc);
    }

    [Fact]
    public void Opens_now_for_six_hours_when_the_template_is_superseded_though_its_revision_stands()
    {
        // The administrator's other way of saying "replace these" (ADR 0062): the same schedule
        // as a revision bump, so a fleet moving to a successor spreads itself just the same.
        var window = RenewalWindow.For(Record(templateRevision: 100), Standing(majorRevision: 100, superseded: true), s_now);

        Assert.Equal(s_now, window.StartUtc);
        Assert.Equal(s_now.AddHours(6), window.EndUtc);
    }

    [Fact]
    public void Opens_now_when_the_template_is_superseded_and_in_no_live_view()
    {
        // The successor is Servable and names it; that the retired template is no longer
        // published anywhere is the expected end of a migration, not a reason to stop advising.
        var window = RenewalWindow.For(Record(), new TemplateStanding(Live: null, MovesToSuccessor: true, RenewalSelected: true), s_now);

        Assert.Equal(s_now, window.StartUtc);
    }

    [Fact]
    public void Keeps_the_schedule_recorded_at_issuance_when_the_template_is_not_in_the_live_view()
    {
        // Discovery may be serving an empty view (ADR 0055), or the template may be gone from
        // every Certification Authority. Neither says the certificate is stale, and the record
        // carries the schedule fixed at issuance.
        var window = RenewalWindow.For(Record(overlapPeriod: TimeSpan.FromDays(14)), s_inNoView, s_now);

        Assert.Equal(s_notAfter.AddDays(-14), window.StartUtc);
        Assert.Equal(s_notAfter.AddDays(-14).AddHours(6), window.EndUtc);
    }

    [Fact]
    public void Lies_in_the_past_once_the_certificate_is_revoked_whatever_the_Template_Revision_says()
    {
        // A revoked certificate is to be replaced at once. The window is the six hours before the
        // revocation, so that any query after it finds the window closed.
        IssuanceRecord record = Record(templateRevision: 100);
        DateTime revokedAt = s_now.AddDays(-1);
        record.Revoke(RevocationReason.KeyCompromise, revokedAt);

        var window = RenewalWindow.For(record, Standing(majorRevision: 101), s_now);

        Assert.Equal(revokedAt.AddHours(-6), window.StartUtc);
        Assert.Equal(revokedAt, window.EndUtc);
    }

    [Fact]
    public void Lies_in_the_past_once_the_certificate_has_been_replaced_whatever_the_Template_Revision_says()
    {
        // A certificate whose replacement has been issued needs no more advice: the client that
        // asked for the replacement already holds it, so the window is closed before this query.
        IssuanceRecord record = Record(templateRevision: 100);
        DateTime replacedAt = s_now.AddDays(-1);
        Assert.True(record.MarkReplaced(replacedAt));

        var window = RenewalWindow.For(record, Standing(majorRevision: 101), s_now);

        Assert.Equal(replacedAt.AddHours(-6), window.StartUtc);
        Assert.Equal(replacedAt, window.EndUtc);
    }

    [Fact]
    public void A_revoked_certificate_reports_the_revocation_and_not_the_replacement()
    {
        // Both put the window in the past, so which wins is invisible to a client — but revocation
        // is the stronger statement and the one an administrator went looking for.
        IssuanceRecord record = Record();
        DateTime revokedAt = s_now.AddDays(-2);
        record.Revoke(RevocationReason.KeyCompromise, revokedAt);
        record.MarkReplaced(s_now.AddDays(-1));

        var window = RenewalWindow.For(record, s_inNoView, s_now);

        Assert.Equal(revokedAt, window.EndUtc);
    }

    [Fact]
    public void A_certificate_is_replaced_once_and_the_first_replacement_is_the_one_recorded()
    {
        // Two Orders can both win a Replacement Claim in a race; one answer is left behind.
        IssuanceRecord record = Record();
        DateTime first = s_now.AddDays(-2);

        Assert.True(record.MarkReplaced(first));
        Assert.False(record.MarkReplaced(s_now.AddDays(-1)));

        Assert.True(record.IsReplaced);
        Assert.Equal(first, record.ReplacedAtUtc);
    }
}
