using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Ports;

namespace TameMyCerts.Acme.Domain.Directory;

/// <summary>
/// What is known about each Certification Authority from its own answers: the last round of
/// Connect-Only Probes, corrected by any submission that has failed to reach one, or been Refused
/// by one, since.
/// </summary>
/// <remarks>
/// <para>
/// Held in the process for the same reason the database's capacity is (ADR 0005): a fact about
/// the world that every node re-derives for itself, not state a client's next request depends on
/// this node remembering. Before the first round nothing is known, and the report says so rather
/// than claiming every Certification Authority is well.
/// </para>
/// <para>
/// A submission that cannot reach a Certification Authority, or that it Refuses, teaches this what
/// the next probe would have, a probe interval early (ADR 0061). The probe interval is
/// the cooldown; there is no second timer.
/// </para>
/// <para>
/// Two of the facts are Servability facts (ADR 0061): a Certification Authority that Refused the
/// Enrollment Identity serves nothing, and one that answered without a Certificate Template the
/// directory listed for it does not serve that template. <see cref="Apply"/> lays them over the
/// directory's view; reachability itself never takes anything away from it. Every change raises
/// <see cref="Changed"/>, so that the catalog can judge Servability again at once rather than at
/// the next discovery refresh.
/// </para>
/// <para>
/// A Certification Authority becoming unreachable or reachable again, and its administration
/// interface failing, being denied or working again, are Audit Events (5005 to 5009), written when the state
/// changes whatever changed it: a probe round, or a submission that could not reach it. Nothing is
/// written for a state that stays; no debouncing, so that flapping shows as flapping.
/// </para>
/// </remarks>
public sealed partial class CertificationAuthorityReachabilityMonitor(
    IAuditSink audit,
    CorrelationContext correlation,
    ILogger<CertificationAuthorityReachabilityMonitor> logger,
    TimeProvider clock)
{
    private readonly TimeProvider _clock = clock;

    // When each Certification Authority currently known unreachable, or with an unusable
    // administration interface, first was found so. Guarded by the lock, which also keeps a probe
    // round and a submission's correction from both announcing one transition.
    private readonly Lock _transitions = new();
    private readonly Dictionary<string, DateTimeOffset> _unreachableSince = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, AdministrationState> _administrationUnusableSince = new(StringComparer.OrdinalIgnoreCase);

    // Outcomes and the time they were taken are replaced together, so that a reader never sees
    // one round's outcomes next to another's timestamp.
    private volatile State _state = new([], LastProbedAt: null, LastProbedTimestamp: 0);

    /// <summary>Raised after every change to what is known, on the thread that made it.</summary>
    public event EventHandler? Changed;

    /// <summary>The outcomes as known now, one per Certification Authority probed or submitted to. Empty until the first round.</summary>
    public IReadOnlyList<CertificationAuthorityReachability> Current => _state.Outcomes;

    /// <summary>When the last round ran, whatever it found; null until the first.</summary>
    public DateTimeOffset? LastProbedAt => _state.LastProbedAt;

    /// <summary>
    /// The clock's <see cref="TimeProvider.GetTimestamp"/> when the last round was recorded, which
    /// the round's age is measured from with <see cref="TimeProvider.GetElapsedTime(long)"/>:
    /// monotonic, so that a clock set back does not make a stalled round look recent.
    /// <see cref="LastProbedAt"/> is what the round's time is shown as. Meaningless while that is null.
    /// </summary>
    public long LastProbedTimestamp => _state.LastProbedTimestamp;

    /// <summary>
    /// Replaces what is known with the outcomes of the round that ran at <paramref name="probedAt"/>.
    /// </summary>
    public void Record(IReadOnlyList<CertificationAuthorityReachability> outcomes, DateTimeOffset probedAt)
    {
        lock (_transitions)
        {
            _state = new State(outcomes, probedAt, _clock.GetTimestamp());

            foreach (CertificationAuthorityReachability outcome in outcomes)
            {
                Announce(outcome);
            }

            // A Certification Authority that left discovery is forgotten with whatever state it
            // was in: no event says it came back, and its Published Templates have their own.
            Forget(_unreachableSince, outcomes);
            Forget(_administrationUnusableSince, outcomes);
        }

        Changed?.Invoke(this, EventArgs.Empty);
    }

    /// <summary>
    /// Records that a submission could not reach the Certification Authority, in place of whatever
    /// the last probe found for it. The round's timestamp stands: this is a correction, not a round.
    /// </summary>
    public void MarkUnreachable(string name, DateTimeOffset at, string failure) =>
        Correct(CertificationAuthorityReachability.Unreachable(name, at, failure));

    /// <summary>
    /// Records that a submission was Refused by the Certification Authority, in place of whatever
    /// the last probe found for it: a correction, as <see cref="MarkUnreachable"/> is.
    /// </summary>
    public void MarkRefused(string name, DateTimeOffset at, string reason) =>
        Correct(CertificationAuthorityReachability.Refusal(name, at, reason));

    /// <summary>
    /// When the Certification Authority was first found unreachable in the outage it is in, as Audit
    /// Event 5006 will name it; null when it is not known to be unreachable.
    /// </summary>
    public DateTimeOffset? UnreachableSince(string name)
    {
        lock (_transitions)
        {
            return _unreachableSince.TryGetValue(name, out DateTimeOffset since) ? since : null;
        }
    }

    /// <summary>
    /// When the Certification Authority's administration interface was first found failing, as Audit
    /// Event 5008 will name it; null when it is not known to be failing.
    /// </summary>
    public DateTimeOffset? AdministrationUnusableSince(string name)
    {
        lock (_transitions)
        {
            return _administrationUnusableSince.TryGetValue(name, out AdministrationState? state) ? state.Since : null;
        }
    }

    /// <summary>
    /// Whether the Certification Authority is known to be unreachable: the last word on it was a
    /// failure to answer. One never probed is not known to be anything, and is tried; one that
    /// Refused was reached.
    /// </summary>
    public bool IsKnownUnreachable(string name) =>
        OutcomeFor(name)?.Answer is ReachabilityAnswer.Unreachable;

    /// <summary>
    /// The directory's view with what the Certification Authorities themselves answered laid over
    /// it. One that Refused the Enrollment Identity is marked so; one that answered has the
    /// Certificate Templates it had not loaded named. One that has not answered — never probed,
    /// or unreachable — is left as the directory has it.
    /// </summary>
    public IReadOnlyList<CertificationAuthority> Apply(IReadOnlyList<CertificationAuthority> view)
    {
        State state = _state;

        return [.. view.Select(certificationAuthority => Outcome(state, certificationAuthority.Name) switch
        {
            { Answer: ReachabilityAnswer.Refused } => certificationAuthority with { Refused = true },
            { Answer: ReachabilityAnswer.Reached } outcome => certificationAuthority with { TemplatesNotLoaded = outcome.TemplatesNotLoaded },
            _ => certificationAuthority,
        })];
    }

    private void Correct(CertificationAuthorityReachability outcome)
    {
        lock (_transitions)
        {
            State state = _state;

            _state = state with
            {
                Outcomes =
                [
                    .. state.Outcomes.Where(known => !string.Equals(known.Name, outcome.Name, StringComparison.OrdinalIgnoreCase)),
                    outcome,
                ],
            };

            Announce(outcome);
        }

        Changed?.Invoke(this, EventArgs.Empty);
    }

    /// <summary>
    /// Writes the Audit Event, and the Diagnostic Log line, for whatever <paramref name="outcome"/>
    /// changed against what was known before (the way <c>DatabaseCapacityMonitor</c> compares the
    /// level it had with the one it has): a Certification Authority becoming unreachable or
    /// reachable again, and its administration interface failing or working again. A Certification
    /// Authority never probed before has nothing to change from, so the first probe that reaches it
    /// writes nothing. Called with the lock held.
    /// </summary>
    private void Announce(CertificationAuthorityReachability outcome)
    {
        string name = outcome.Name;
        var envelope = AuditEnvelope.ForCertificationAuthority(correlation.Current, name);

        if (outcome.Answer is ReachabilityAnswer.Unreachable)
        {
            // The administration interface is not probed on a Certification Authority that was not
            // reached, so what was known of it no longer holds, and nothing says it recovered.
            _administrationUnusableSince.Remove(name);

            if (_unreachableSince.TryAdd(name, outcome.ProbedAt))
            {
                audit.Write(AuditEvents.CertificationAuthorityUnreachableEvent(envelope, outcome.Failure ?? string.Empty));
            }

            return;
        }

        if (_unreachableSince.Remove(name, out DateTimeOffset unreachableSince))
        {
            Log.Reachable(logger, name, unreachableSince);
            audit.Write(AuditEvents.CertificationAuthorityReachableEvent(envelope, unreachableSince));
        }

        if (outcome.AdministrationFailure is string failure)
        {
            // A denial (the officer right is missing) and a failure to get there (the path is
            // blocked) are different events with different remedies, so a change from one to the
            // other is announced, and the time the interface first failed is kept.
            DateTimeOffset since = _administrationUnusableSince.TryGetValue(name, out AdministrationState? known) ? known.Since : outcome.ProbedAt;

            if (known is null || known.Denied != outcome.AdministrationDenied)
            {
                audit.Write(outcome.AdministrationDenied
                    ? AuditEvents.CertificationAuthorityAdministrationDeniedEvent(envelope, failure)
                    : AuditEvents.CertificationAuthorityAdministrationUnusableEvent(envelope, failure));
            }

            _administrationUnusableSince[name] = new AdministrationState(since, outcome.AdministrationDenied);
        }
        else if (!outcome.AdministrationProbed)
        {
            // Revocation is off: the probe stopped, its state is dropped, and switching revocation
            // off is already recorded where the settings change is.
            _administrationUnusableSince.Remove(name);
        }
        else if (_administrationUnusableSince.Remove(name, out AdministrationState? unusable))
        {
            Log.AdministrationUsable(logger, name, unusable.Since);
            audit.Write(AuditEvents.CertificationAuthorityAdministrationUsableEvent(envelope, unusable.Since));
        }
    }

    private static void Forget<T>(Dictionary<string, T> since, IReadOnlyList<CertificationAuthorityReachability> outcomes)
    {
        foreach (string name in since.Keys.Except(outcomes.Select(outcome => outcome.Name), StringComparer.OrdinalIgnoreCase).ToList())
        {
            since.Remove(name);
        }
    }

    private CertificationAuthorityReachability? OutcomeFor(string name) => Outcome(_state, name);

    private static CertificationAuthorityReachability? Outcome(State state, string name) =>
        state.Outcomes.FirstOrDefault(outcome => string.Equals(outcome.Name, name, StringComparison.OrdinalIgnoreCase));

    // When the administration interface first failed, and whether the Certification Authority
    // answered by denying the Enrollment Identity (rather than not being reached over TCP 445).
    private sealed record AdministrationState(DateTimeOffset Since, bool Denied);

    private sealed record State(IReadOnlyList<CertificationAuthorityReachability> Outcomes, DateTimeOffset? LastProbedAt, long LastProbedTimestamp);

    private static partial class Log
    {
        [LoggerMessage(
            Level = LogLevel.Information,
            Message = "Certification Authority {CertificationAuthority} can be reached again; it had been unreachable since {UnreachableSince:u}.")]
        public static partial void Reachable(ILogger logger, string certificationAuthority, DateTimeOffset unreachableSince);

        [LoggerMessage(
            Level = LogLevel.Information,
            Message = "The administration interface of Certification Authority {CertificationAuthority} can be used again; it had been unusable since {UnusableSince:u}.")]
        public static partial void AdministrationUsable(ILogger logger, string certificationAuthority, DateTimeOffset unusableSince);
    }
}

/// <summary>What a Certification Authority answered when last probed or submitted to.</summary>
public enum ReachabilityAnswer
{
    /// <summary>It answered, and let the Enrollment Identity ask.</summary>
    Reached,

    /// <summary>It answered, and Refused the Enrollment Identity: it does not grant Request Certificates on itself.</summary>
    Refused,

    /// <summary>It did not answer: the connection could not be made, or the call was not answered within the probe's deadline.</summary>
    Unreachable,
}

/// <summary>
/// One Certification Authority as the last probe, or the last submission since, found it.
/// </summary>
/// <param name="Name">The <c>cn</c> of the Certification Authority, as discovery knows it.</param>
/// <param name="ProbedAt">When it was last probed or submitted to.</param>
/// <param name="Answer">What it answered.</param>
/// <param name="Failure">Why it could not be reached, or what it said when it Refused; null when it was reached.</param>
public sealed record CertificationAuthorityReachability(
    string Name,
    DateTimeOffset ProbedAt,
    ReachabilityAnswer Answer,
    string? Failure)
{
    private static readonly IReadOnlySet<string> s_none = new HashSet<string>(StringComparer.Ordinal);

    /// <summary>Whether the last attempt reached it, Refused or not.</summary>
    public bool IsReachable => Answer is not ReachabilityAnswer.Unreachable;

    /// <summary>
    /// The OIDs of the Certificate Templates the directory listed for this Certification Authority
    /// when it was probed and it did not list among those it had loaded. Empty unless it was reached and said
    /// which it had loaded; a template the directory listed only after the probe is never among
    /// them, so that an ordinary publication is not reported as a defect until a probe has had the
    /// chance to see it (ADR 0061).
    /// </summary>
    public IReadOnlySet<string> TemplatesNotLoaded { get; init; } = s_none;

    /// <summary>
    /// Why the Certification Authority's administration interface, which revocation goes through,
    /// could not be used when it was last probed (ADR 0004). Null when it answered, and when it was
    /// not probed: that is, while revocation is disabled, or the Certification Authority was not reached.
    /// </summary>
    public string? AdministrationFailure { get; init; }

    /// <summary>
    /// Whether <see cref="AdministrationFailure"/> is the Certification Authority's own refusal: it
    /// answered, and the Enrollment Identity lacks the officer right revocation needs. False for a
    /// failure to get an answer, which is the path (TCP 445) being blocked.
    /// </summary>
    public bool AdministrationDenied { get; init; }

    /// <summary>
    /// Whether the administration interface was probed at all: false while revocation is disabled
    /// and for a Certification Authority that was not reached, true whether the probe succeeded or
    /// failed. What tells a recovery from the probe having stopped.
    /// </summary>
    public bool AdministrationProbed { get; init; }

    /// <summary>
    /// A Certification Authority that answered. <paramref name="loaded"/> is what it said it had
    /// loaded, or null when that could not be read, in which case nothing is taken from what the
    /// directory lists.
    /// </summary>
    /// <param name="name">The Certification Authority's <c>cn</c>.</param>
    /// <param name="at">When it answered.</param>
    /// <param name="listed">
    /// The OIDs of the Certificate Templates the directory listed for it at the time. A template
    /// without one is passed over: it is not Servable for that reason, not for this one.
    /// </param>
    /// <param name="loaded">The OIDs of the Certificate Templates it named as loaded, or null.</param>
    public static CertificationAuthorityReachability Reached(
        string name,
        DateTimeOffset at,
        IEnumerable<string> listed,
        IReadOnlySet<string>? loaded) =>
        new(name, at, ReachabilityAnswer.Reached, Failure: null)
        {
            TemplatesNotLoaded = loaded is null
                ? s_none
                : new HashSet<string>(listed.Where(oid => oid.Length > 0 && !loaded.Contains(oid)), StringComparer.Ordinal),
        };

    /// <summary>A Certification Authority that answered and Refused the Enrollment Identity, in its own words.</summary>
    public static CertificationAuthorityReachability Refusal(string name, DateTimeOffset at, string reason) =>
        new(name, at, ReachabilityAnswer.Refused, reason);

    /// <summary>A Certification Authority that could not be reached, and why.</summary>
    public static CertificationAuthorityReachability Unreachable(string name, DateTimeOffset at, string failure) =>
        new(name, at, ReachabilityAnswer.Unreachable, failure);
}
