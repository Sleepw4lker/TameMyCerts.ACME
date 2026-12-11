using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Renewal;

namespace TameMyCerts.Acme.Domain.Tests.Renewal;

/// <summary>
/// When a certificate counts as not renewed, what renews it, and what is written about it
/// (ADR 0009).
/// </summary>
public sealed class RenewalContinuityTests
{
    private static readonly DateTime s_issued = new(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    // A 90-day certificate whose Renewal Window opens 30 days before expiry, at day 60 of 90.
    private static RenewalCandidate Candidate(
        string identifiers = "dns:a.example.test dns:b.example.test",
        RevocationReason? revoked = null,
        RenewalNotice notice = RenewalNotice.None,
        string? sameSetSuccessor = null,
        string serial = "0A",
        int lifetimeDays = 90) =>
        new(
            "record",
            "account",
            identifiers,
            "CONTOSO-CA",
            serial,
            s_issued,
            s_issued.AddDays(lifetimeDays),
            s_issued.AddDays(lifetimeDays).AddDays(-30),
            revoked,
            notice,
            sameSetSuccessor);

    private static readonly DateTime s_due = s_issued.AddDays(60) + RenewalWindow.Spread;

    [Fact]
    public void Renewal_is_due_at_the_later_of_the_Renewal_Window_s_end_and_two_thirds_of_the_lifetime()
    {
        // The window ends after two thirds: the window decides.
        Assert.Equal(s_due, RenewalContinuity.DueAt(Candidate()));

        // A window opening at half the lifetime ends before two thirds: two thirds decides.
        Assert.Equal(
            s_issued.AddDays(60),
            RenewalContinuity.DueAt(s_issued, s_issued.AddDays(90), s_issued.AddDays(45)));
    }

    [Fact]
    public void A_revoked_certificate_is_resolved_whatever_else_holds()
    {
        RenewalTransition transition = RenewalContinuity.Decide(Candidate(revoked: RevocationReason.CessationOfOperation), [], s_issued)!;

        Assert.Equal(RenewalNotice.Resolved, transition.To);
        Assert.True(transition.IsSilent);
        Assert.False(RenewalContinuity.NeedsCoverage(transition.Candidate, s_due));
    }

    [Fact]
    public void A_later_certificate_for_the_same_set_resolves_it_without_reading_anything_else()
    {
        RenewalTransition transition = RenewalContinuity.Decide(Candidate(notice: RenewalNotice.Overdue, sameSetSuccessor: "0B"), [], s_due)!;

        Assert.Equal(RenewalNotice.Resolved, transition.To);
        Assert.Equal(["0B"], transition.Successors);
        Assert.False(transition.IsSilent);
    }

    [Fact]
    public void Before_renewal_is_due_nothing_is_decided()
    {
        Assert.False(RenewalContinuity.NeedsCoverage(Candidate(), s_due.AddTicks(-1)));
        Assert.Null(RenewalContinuity.Decide(Candidate(), [], s_due.AddTicks(-1)));
        Assert.True(RenewalContinuity.NeedsCoverage(Candidate(notice: RenewalNotice.Overdue), s_issued));
    }

    [Fact]
    public void Later_certificates_that_cover_every_name_between_them_resolve_it()
    {
        IssuedIdentifiers[] later =
        [
            new("dns:A.example.test", "0B", s_issued.AddDays(61)),
            new("dns:b.example.test dns:c.example.test", "0C", s_issued.AddDays(62)),
        ];

        RenewalTransition transition = RenewalContinuity.Decide(Candidate(), later, s_due)!;

        Assert.Equal(RenewalNotice.Resolved, transition.To);
        Assert.Equal(["0B", "0C"], transition.Successors.Order());
        Assert.True(transition.IsSilent);
    }

    [Fact]
    public void A_name_several_later_certificates_cover_names_the_latest_of_them_as_its_successor()
    {
        IssuedIdentifiers[] later =
        [
            new("dns:a.example.test dns:b.example.test", "0B", s_issued.AddDays(61)),
            new("dns:a.example.test dns:b.example.test", "0D", s_issued.AddDays(63)),
            new("dns:a.example.test dns:b.example.test", "0C", s_issued.AddDays(62)),
        ];

        RenewalTransition transition = RenewalContinuity.Decide(Candidate(), later, s_due)!;

        Assert.Equal(RenewalNotice.Resolved, transition.To);
        Assert.Equal(["0D"], transition.Successors);
    }

    [Fact]
    public void A_name_no_later_certificate_covers_is_reported_alone_with_the_successors_of_the_others()
    {
        IssuedIdentifiers[] later =
        [
            new("dns:a.example.test", "0B", s_issued.AddDays(61)),
            new("dns:b.example.test", "0E", s_issued.AddDays(-1)),
            new("dns:b.example.test", "0F", s_issued),
        ];

        RenewalTransition transition = RenewalContinuity.Decide(Candidate(), later, s_due)!;

        Assert.Equal(RenewalNotice.Overdue, transition.To);
        Assert.Equal(["dns:b.example.test"], transition.Unrenewed);
        Assert.Equal(["0B"], transition.Successors);
        Assert.Equal(s_due, transition.DueAtUtc);
    }

    [Theory]
    [InlineData(83, RenewalNotice.Expiring)]
    [InlineData(90, RenewalNotice.Expired)]
    public void The_step_follows_the_expiry(int day, RenewalNotice step)
    {
        Assert.Equal(step, RenewalContinuity.Decide(Candidate(), [], s_issued.AddDays(day))!.To);
    }

    [Fact]
    public void A_step_already_taken_is_not_taken_again()
    {
        Assert.Null(RenewalContinuity.Decide(Candidate(notice: RenewalNotice.Overdue), [], s_due));
    }

    [Fact]
    public void The_events_carry_the_certificate_the_names_not_renewed_and_the_successors()
    {
        RenewalTransition overdue = new(Candidate(), RenewalNotice.Overdue, s_due, ["dns:b.example.test"], ["0B"]);

        AdminEvent written = RenewalContinuity.EventFor(overdue, "correlation");

        Assert.Equal(AdminEvents.CertificateRenewalOverdue.Id, written.Id);
        Assert.Equal("RenewalOverdue/CONTOSO-CA/0A", written.Condition);
        Assert.Equal("2026-03-02T06:00:00Z", written.Field(AdminFieldNames.Since));
        Assert.Equal("2026-04-01T00:00:00Z", written.Field(AdminFieldNames.NotAfter));
        Assert.Equal("dns:b.example.test", written.Field(AdminFieldNames.UnrenewedIdentifiers));
        Assert.Equal("0B", written.Field(AdminFieldNames.SuccessorSerialNumbers));
        Assert.Equal(AdminEvents.CertificateExpiringUnrenewed.Id, RenewalContinuity.EventFor(overdue with { To = RenewalNotice.Expiring }, "c").Id);
        AdminEvent expired = RenewalContinuity.EventFor(overdue with { Successors = [], To = RenewalNotice.Expired }, "c");
        Assert.Equal(AdminEvents.CertificateExpiredUnrenewed.Id, expired.Id);
        Assert.Equal("-", expired.Field(AdminFieldNames.SuccessorSerialNumbers));
        ArgumentOutOfRangeException noEvent = Assert.Throws<ArgumentOutOfRangeException>(() => RenewalContinuity.EventFor(overdue with { To = RenewalNotice.None }, "c"));
        Assert.StartsWith("No Admin Event tells of this step.", noEvent.Message);
    }

    [Fact]
    public void A_resolution_says_whether_the_certificate_was_renewed_or_revoked()
    {
        AdminEvent renewed = RenewalContinuity.EventFor(new(Candidate(notice: RenewalNotice.Overdue), RenewalNotice.Resolved, s_due, [], ["0B"]), "c");
        AdminEvent revoked = RenewalContinuity.EventFor(
            new(Candidate(notice: RenewalNotice.Overdue, revoked: RevocationReason.CessationOfOperation), RenewalNotice.Resolved, s_due, [], []),
            "c");

        Assert.Equal(AdminEvents.CertificateRenewalResolved.Id, renewed.Id);
        Assert.Equal(RenewalContinuity.Renewed, renewed.Field(AdminFieldNames.Resolution));
        Assert.Equal("0B", renewed.Field(AdminFieldNames.SuccessorSerialNumbers));
        Assert.Equal("-", renewed.Field(AdminFieldNames.Reason));
        Assert.Equal(RenewalContinuity.Revoked, revoked.Field(AdminFieldNames.Resolution));
        Assert.Equal("-", revoked.Field(AdminFieldNames.SuccessorSerialNumbers));
        Assert.Equal("CessationOfOperation", revoked.Field(AdminFieldNames.Reason));
    }

    [Fact]
    public void A_summary_counts_every_certificate_and_names_the_twenty_that_expire_first()
    {
        RenewalTransition[] transitions =
        [
            .. Enumerable.Range(0, 25).Select(index => new RenewalTransition(
                Candidate(
                    identifiers: index is 0 ? "dns:only.example.test" : "dns:a.example.test dns:b.example.test dns:c.example.test",
                    serial: (100 - index).ToString("X2", System.Globalization.CultureInfo.InvariantCulture),
                    lifetimeDays: 90 + (index % 5)) with { AccountId = "account" + (index % 2) },
                RenewalNotice.Overdue,
                s_due.AddDays(index),
                ["dns:a.example.test"],
                [])),
        ];

        AdminEvent summary = RenewalContinuity.SummaryFor(RenewalNotice.Overdue, transitions, "correlation");

        Assert.Equal(AdminEvents.CertificatesRenewalOverdue.Id, summary.Id);
        Assert.Equal("25", summary.Field(AdminFieldNames.Count));
        Assert.Equal(RenewalContinuity.MaximumSingleEvents, summary.Field(AdminFieldNames.Certificates)!.Split("; ").Length);
        Assert.StartsWith("50 dns:a.example.test (+2) 2026-04-01T00:00:00Z; 55 dns:a.example.test (+2) 2026-04-01T00:00:00Z", summary.Field(AdminFieldNames.Certificates));
        Assert.Contains("64 dns:only.example.test 2026-04-01T00:00:00Z", summary.Field(AdminFieldNames.Certificates));
        Assert.Equal("account0 account1", summary.Field(AdminFieldNames.SampleIds));
        Assert.Equal("2026-03-02T06:00:00Z", summary.Field(AdminFieldNames.Since));
        Assert.Equal("RenewalOverdue/Overdue", summary.Condition);
        Assert.Equal(AdminEvents.CertificatesExpiringUnrenewed.Id, RenewalContinuity.SummaryFor(RenewalNotice.Expiring, transitions, "c").Id);
        Assert.Equal(AdminEvents.CertificatesExpiredUnrenewed.Id, RenewalContinuity.SummaryFor(RenewalNotice.Expired, transitions, "c").Id);
        Assert.Equal(AdminEvents.CertificatesRenewalResolved.Id, RenewalContinuity.SummaryFor(RenewalNotice.Resolved, transitions, "c").Id);
        ArgumentOutOfRangeException noSummary = Assert.Throws<ArgumentOutOfRangeException>(() => RenewalContinuity.SummaryFor(RenewalNotice.None, transitions, "c"));
        Assert.StartsWith("No Admin Event tells of this step.", noSummary.Message);
    }
}
