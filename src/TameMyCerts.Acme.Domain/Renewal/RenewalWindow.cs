using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Domain.Renewal;

/// <summary>
/// The period during which the ACME Server advises a client to replace a certificate it already
/// holds (RFC 9773), derived from the Certificate Template the way autoenrollment derives its own
/// schedule, and fixed for each certificate when it is issued (ADR 0012).
/// </summary>
/// <remarks>
/// <para>
/// While the Template Revision stands, the window is the six hours from the scheduled start the
/// Issuance Record keeps: where the template's Renewal Period began when the certificate was
/// issued, but never before half the certificate's real lifetime has passed, so that a certificate
/// the Certification Authority issued for less than its template's validity renews once, halfway
/// through its short life, rather than on every run (<see cref="ScheduledStart"/>). A later change to the
/// Renewal Period reaches only certificates issued after it. When the live Template Revision
/// exceeds the one recorded at issuance — the administrator's "Reenroll All Certificate Holders" —
/// and a renewal of the same request would be issued (ADR 0012), the window opens the moment renewal is first advised for the certificate and closes six hours
/// later, so that clients, which pick a uniformly random point inside the window, spread
/// themselves over those hours rather than stampede the Certification Authority. Minor revision
/// changes are not read by discovery at all and so cannot move the window, matching
/// autoenrollment. A revoked certificate, and one a later Order has replaced, report a window in
/// the past. A certificate from a Superseded Template whose renewal would be issued from a
/// successor naming it is advised exactly as one behind a Template Revision bump
/// (ADR 0062): one schedule, whichever signal the administrator gave.
/// </para>
/// <para>
/// This is advice, and nothing more. A client that does not implement renewal information keeps
/// its certificate until expiry, so a Template Revision bump is not an enforcement mechanism.
/// </para>
/// </remarks>
public sealed record RenewalWindow(DateTime StartUtc, DateTime EndUtc)
{
    /// <summary>
    /// How wide a window is: the hours over which a fleet told to renew at once spreads itself, and
    /// the least distance a window keeps from the certificate's expiry.
    /// </summary>
    public static readonly TimeSpan Spread = TimeSpan.FromHours(6);

    /// <summary>
    /// The window for a certificate, given where its Certificate Template stands now. Where the
    /// template stands decides only whether the certificate is stale; a current certificate keeps
    /// the schedule recorded at issuance, whatever the template's Renewal Period says now. A
    /// template in no Certification Authority's live view allows no revision comparison.
    /// </summary>
    public static RenewalWindow For(IssuanceRecord record, TemplateStanding standing, DateTime now)
    {
        if (record.RevokedAtUtc is DateTime revokedAt)
        {
            return new RenewalWindow(revokedAt - Spread, revokedAt);
        }

        // A certificate that has been replaced needs no more advice, whatever the Template Revision
        // says: the client that asked for the replacement already has it.
        if (record.ReplacedAtUtc is DateTime replacedAt)
        {
            return new RenewalWindow(replacedAt - Spread, replacedAt);
        }

        if (record.IsStale(standing))
        {
            // From when renewal was first advised, not from this query: the window has to stand
            // still for a client's random point in it to arrive.
            DateTime opensAt = record.RenewalAdvisedAtUtc ?? now;

            return new RenewalWindow(opensAt, opensAt + Spread);
        }

        return new RenewalWindow(record.RenewalWindowOpensAtUtc, record.RenewalWindowOpensAtUtc + Spread);
    }

    /// <summary>
    /// Where the window of a current certificate opens, worked out once, when it is issued, and
    /// kept on its Issuance Record (ADR 0012): one Renewal Period before expiry, but not before
    /// half the certificate's real lifetime has passed, and never so late that the window would
    /// close after expiry.
    /// </summary>
    /// <param name="issuedAtUtc">When the certificate was issued.</param>
    /// <param name="notAfterUtc">When it expires, as the Certification Authority issued it.</param>
    /// <param name="renewalPeriod">The Certificate Template's Renewal Period at issuance.</param>
    public static DateTime ScheduledStart(DateTime issuedAtUtc, DateTime notAfterUtc, TimeSpan renewalPeriod)
    {
        // A Renewal Period shorter than the spread would put the window's end after expiry. One
        // reaching back past the first date there is puts its start before any date, so half the
        // lifetime decides: this runs after the Certification Authority issued, and must not throw
        // on whatever an administrator wrote into pKIOverlapPeriod.
        // Stryker disable once Equality: at equality both branches give the same value
        TimeSpan lead = renewalPeriod > Spread ? renewalPeriod : Spread;
        // Stryker disable once Equality: at equality notAfterUtc - lead is DateTime.MinValue, the value the other branch gives
        DateTime byRenewalPeriod = lead >= notAfterUtc - DateTime.MinValue ? DateTime.MinValue : notAfterUtc - lead;

        // Half, in whole ticks, rounded up. Only a certificate whose Renewal Period is longer than
        // half its real life is moved, which a template keeping its Renewal Period at most half its
        // validity never issues unless the Certification Authority shortened it.
        long lifetime = (notAfterUtc - issuedAtUtc).Ticks;
        DateTime byLifetime = issuedAtUtc + TimeSpan.FromTicks(lifetime - (lifetime / 2));

        // Stryker disable once Equality: at equality both branches give the same value
        DateTime start = byLifetime > byRenewalPeriod ? byLifetime : byRenewalPeriod;
        DateTime latest = notAfterUtc - Spread;

        // A certificate living less than twelve hours: half of it plus the spread would end after
        // expiry, so the window is its last six hours.
        // Stryker disable once Equality: at equality both branches give the same value
        return start < latest ? start : latest;
    }
}
