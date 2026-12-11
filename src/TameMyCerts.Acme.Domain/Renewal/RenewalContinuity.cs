using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Orders;

namespace TameMyCerts.Acme.Domain.Renewal;

/// <summary>
/// The rules by which a certificate this ACME Server issued counts as not renewed, and the Admin
/// Events that say so (ADR 0009).
/// </summary>
/// <remarks>
/// <para>
/// A certificate is overdue once its renewal was due and no later certificate covers its
/// Identifiers. Its renewal is due at the later of two moments: the end of the Renewal Window
/// recorded at issuance, which a client following renewal information (RFC 9773) renews within,
/// and two thirds of its lifetime, where a client that does not follow it renews by its own
/// schedule. The later of the two, so that neither kind of client is reported before it had its
/// chance.
/// </para>
/// <para>
/// A successor is any certificate this ACME Server issued later and that was not revoked, whichever
/// Account ordered it and whether or not its Order named this one as replaced: many clients order a
/// new certificate rather than renew. It renews the Identifiers it covers; a name that no later
/// certificate covers is what an administrator is told about, alone, with the certificates that
/// renewed the others. A revoked certificate needs no renewal: revoking a retired host's certificate
/// with the reason <c>cessationOfOperation</c> is how the condition is ended on purpose.
/// </para>
/// <para>
/// A certificate is written about at most three times in its life: a Warning when it becomes
/// overdue, an Error <see cref="ExpiringWithin"/> before it expires, and an Error when it expires or
/// an Information when it is renewed or revoked, whichever comes first. These are not repeated
/// daily. One evaluation writes at most <see cref="MaximumSingleEvents"/> events about single
/// certificates, across all its steps; for the certificates of a step that do not fit, one event
/// counts them and names up to <see cref="MaximumSingleEvents"/> closest to expiry instead. The
/// values are constants recorded in ADR 0009, not settings.
/// </para>
/// </remarks>
public static class RenewalContinuity
{
    /// <summary>How long before expiry a certificate still not renewed is written about again, at Error.</summary>
    public static readonly TimeSpan ExpiringWithin = TimeSpan.FromDays(7);

    /// <summary>How often the certificates are evaluated.</summary>
    public static readonly TimeSpan EvaluationInterval = TimeSpan.FromDays(1);

    /// <summary>How many events about single certificates one evaluation writes at most, across all its steps; a step that does not fit is one summary.</summary>
    public const int MaximumSingleEvents = 20;

    /// <summary>What <see cref="AdminFieldNames.Resolution"/> says of a certificate a later one renewed.</summary>
    public const string Renewed = "Renewed";

    /// <summary>What <see cref="AdminFieldNames.Resolution"/> says of a certificate that was revoked.</summary>
    public const string Revoked = "Revoked";

    /// <summary>
    /// When the renewal of a certificate was due: the later of its Renewal Window's end and two
    /// thirds of its lifetime. Marked UTC whatever the database handed back, so that it becomes the
    /// same instant as an Admin Event's <c>Since</c> on a host in any time zone.
    /// </summary>
    public static DateTime DueAt(DateTime issuedAtUtc, DateTime notAfterUtc, DateTime renewalWindowOpensAtUtc)
    {
        DateTime windowEnds = renewalWindowOpensAtUtc + RenewalWindow.Spread;
        DateTime twoThirds = issuedAtUtc + TimeSpan.FromTicks((notAfterUtc - issuedAtUtc).Ticks / 3 * 2);

        // Stryker disable once Equality: at equality both branches give the same value
        return DateTime.SpecifyKind(windowEnds > twoThirds ? windowEnds : twoThirds, DateTimeKind.Utc);
    }

    /// <summary>When the renewal of the candidate was due.</summary>
    public static DateTime DueAt(RenewalCandidate candidate) =>
        DueAt(candidate.IssuedAtUtc, candidate.NotAfterUtc, candidate.RenewalWindowOpensAtUtc);

    /// <summary>
    /// Whether deciding about the candidate needs the later certificates that share its names: it is
    /// neither revoked nor renewed for exactly its Identifier set, and either already written about or
    /// due.
    /// </summary>
    public static bool NeedsCoverage(RenewalCandidate candidate, DateTime now) =>
        candidate.RevocationReason is null
        && candidate.SameSetSuccessor is null
        && (candidate.Notice is not RenewalNotice.None || now >= DueAt(candidate));

    /// <summary>
    /// Where the candidate's notice moves now, or null when it stays. <paramref name="later"/> must
    /// hold every certificate issued after it and not revoked that shares a name with it, whenever
    /// <see cref="NeedsCoverage"/> says so; otherwise it is not read.
    /// </summary>
    public static RenewalTransition? Decide(RenewalCandidate candidate, IEnumerable<IssuedIdentifiers> later, DateTime now)
    {
        DateTime due = DueAt(candidate);

        if (candidate.RevocationReason is not null)
        {
            return new RenewalTransition(candidate, RenewalNotice.Resolved, due, [], []);
        }

        if (candidate.SameSetSuccessor is string successor)
        {
            return new RenewalTransition(candidate, RenewalNotice.Resolved, due, [], [successor]);
        }

        if (!NeedsCoverage(candidate, now))
        {
            return null;
        }

        (IReadOnlyList<string> unrenewed, IReadOnlyList<string> successors) = Coverage(candidate, later);

        if (unrenewed.Count is 0)
        {
            return new RenewalTransition(candidate, RenewalNotice.Resolved, due, [], successors);
        }

        RenewalNotice to = now >= candidate.NotAfterUtc
            ? RenewalNotice.Expired
            : now >= candidate.NotAfterUtc - ExpiringWithin ? RenewalNotice.Expiring : RenewalNotice.Overdue;

        return to == candidate.Notice ? null : new RenewalTransition(candidate, to, due, unrenewed, successors);
    }

    /// <summary>
    /// Which of the candidate's Identifiers no certificate issued after it covers, and which later
    /// certificates cover the others, latest first.
    /// </summary>
    public static (IReadOnlyList<string> Unrenewed, IReadOnlyList<string> Successors) Coverage(
        RenewalCandidate candidate,
        IEnumerable<IssuedIdentifiers> later)
    {
        List<string> unrenewed = [];
        HashSet<string> successors = new(StringComparer.Ordinal);
        IssuedIdentifiers[] after = [.. later.Where(issued => issued.IssuedAtUtc > candidate.IssuedAtUtc).OrderByDescending(issued => issued.IssuedAtUtc)];

        foreach (string name in NamesOf(candidate.Identifiers))
        {
            IssuedIdentifiers? covering = after.FirstOrDefault(issued => NamesOf(issued.Identifiers).Contains(name, Identifier.JoinedNameComparer));

            if (covering is null)
            {
                unrenewed.Add(name);
            }
            else
            {
                successors.Add(covering.SerialNumber);
            }
        }

        return (unrenewed, [.. successors]);
    }

    /// <summary>The names, each as type and value, of Identifiers as <c>Identifier.Join</c> wrote them.</summary>
    public static string[] NamesOf(string identifiers) => Identifier.SplitJoined(identifiers);

    /// <summary>The condition key of one certificate, which every event about it carries.</summary>
    public static string ConditionOf(RenewalCandidate candidate) =>
        AdminEventDefinition.ConditionKey("RenewalOverdue", candidate.CertificationAuthority, candidate.SerialNumber);

    /// <summary>The Admin Event that tells of one certificate's move.</summary>
    /// <exception cref="ArgumentOutOfRangeException">The move is to <see cref="RenewalNotice.None"/>, which nothing writes.</exception>
    public static AdminEvent EventFor(RenewalTransition transition, string correlationId)
    {
        RenewalCandidate candidate = transition.Candidate;
        var envelope = AdminEventEnvelope.ForOccurrence(ConditionOf(candidate), transition.DueAtUtc, correlationId);
        string notAfter = EventFieldValues.Timestamp(candidate.NotAfterUtc);
        string successors = transition.Successors.Count is 0 ? AdminFieldValues.NotApplicable : string.Join(' ', transition.Successors);

        if (transition.To is RenewalNotice.Resolved)
        {
            return AdminEvents.CertificateRenewalResolved.Create(
                envelope,
                candidate.AccountId,
                candidate.CertificationAuthority,
                candidate.SerialNumber,
                notAfter,
                candidate.RevocationReason is null ? Renewed : Revoked,
                successors,
                candidate.RevocationReason?.ToString() ?? AdminFieldValues.NotApplicable);
        }

        return SingleDefinition(transition.To).Create(
            envelope,
            candidate.AccountId,
            candidate.CertificationAuthority,
            candidate.SerialNumber,
            notAfter,
            string.Join(' ', transition.Unrenewed),
            successors);
    }

    /// <summary>
    /// The one Admin Event that tells of many certificates taking the same step: how many, and the
    /// <see cref="MaximumSingleEvents"/> closest to expiry.
    /// </summary>
    /// <param name="to">The step they all take.</param>
    /// <param name="transitions">The moves, at least one.</param>
    /// <param name="correlationId">The correlation identifier of the evaluation.</param>
    public static AdminEvent SummaryFor(RenewalNotice to, IReadOnlyCollection<RenewalTransition> transitions, string correlationId)
    {
        RenewalTransition[] closest = [.. transitions
            .OrderBy(transition => transition.Candidate.NotAfterUtc)
            .ThenBy(transition => transition.Candidate.SerialNumber, StringComparer.Ordinal)
            .Take(MaximumSingleEvents)];

        return SummaryDefinition(to).Create(
            AdminEventEnvelope.ForAggregate(
                AdminEventDefinition.ConditionKey("RenewalOverdue", to.ToString()),
                transitions.Min(transition => transition.DueAtUtc),
                correlationId,
                closest.Select(transition => transition.Candidate.AccountId).Distinct(StringComparer.Ordinal)),
            AdminFieldValues.Number(transitions.Count),
            string.Join("; ", closest.Select(transition => Describe(transition.Candidate))));
    }

    /// <summary>One certificate as a summary lists it: serial number, first name, how many more, expiry.</summary>
    private static string Describe(RenewalCandidate candidate)
    {
        string[] names = NamesOf(candidate.Identifiers);
        string more = names.Length > 1 ? $" (+{AdminFieldValues.Number(names.Length - 1)})" : string.Empty;

        return $"{candidate.SerialNumber} {names[0]}{more} {EventFieldValues.Timestamp(candidate.NotAfterUtc)}";
    }

    private static AdminEventDefinition SingleDefinition(RenewalNotice to) => to switch
    {
        RenewalNotice.Overdue => AdminEvents.CertificateRenewalOverdue,
        RenewalNotice.Expiring => AdminEvents.CertificateExpiringUnrenewed,
        RenewalNotice.Expired => AdminEvents.CertificateExpiredUnrenewed,
        _ => throw new ArgumentOutOfRangeException(nameof(to), to, "No Admin Event tells of this step."),
    };

    private static AdminEventDefinition SummaryDefinition(RenewalNotice to) => to switch
    {
        RenewalNotice.Overdue => AdminEvents.CertificatesRenewalOverdue,
        RenewalNotice.Expiring => AdminEvents.CertificatesExpiringUnrenewed,
        RenewalNotice.Expired => AdminEvents.CertificatesExpiredUnrenewed,
        RenewalNotice.Resolved => AdminEvents.CertificatesRenewalResolved,
        _ => throw new ArgumentOutOfRangeException(nameof(to), to, "No Admin Event tells of this step."),
    };
}
