using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Server.Issuance;

/// <summary>
/// Raises Admin Event 6060 for a Certification Authority one of whose calls has been in flight for
/// longer than <see cref="HungAfter"/>, and clears it with 6061 once none is (ADR 0009).
/// </summary>
/// <remarks>
/// <para>
/// A Certification Authority that answers slowly under a burst of renewals is busy, not hung: its
/// calls finish, and callers beyond <see cref="CertificationAuthorityCallLimit.MaximumConcurrentCalls"/>
/// wait for a place and are told to retry, each in the Diagnostic Log. That is no condition for an
/// administrator, so the number of calls waiting or in flight raises nothing. A round trip takes
/// seconds; one still in flight after <see cref="HungAfter"/> is a Certification Authority that took
/// the call and never answered, which holds its place until the process ends, and four of them stop
/// every submission, retrieval and revocation there.
/// </para>
/// <para>
/// Measured every background cycle from the places the calls hold
/// (<see cref="CertificationAuthorityCallLimit.CallsInFlight"/>), so it sees submissions, retrievals and
/// the revocations a client asks for. The probes and the revocation of a certificate the ACME Server
/// rejected take no place and are not counted: the probes have a deadline of their own, and the
/// revocation follows a submission the same Certification Authority has just answered.
/// </para>
/// </remarks>
public sealed class CertificationAuthorityHangMonitor
{
    /// <summary>How long a call may be in flight before its Certification Authority counts as hung.</summary>
    public static readonly TimeSpan HungAfter = TimeSpan.FromMinutes(5);

    private const string ConditionName = nameof(AdminEvents.CertificationAuthorityCallHung);

    private readonly CertificationAuthorityCallLimit _callLimit;
    private readonly CorrelationContext _correlation;
    private readonly TimeProvider _clock;
    private readonly Lock _lock = new();

    // A Certification Authority is named by its configuration string, in whatever case a caller wrote
    // it, so a condition raised again in another case keeps its beginning and its first spelling.
    private readonly AdminConditionTracker _hung;

    /// <summary>Creates the monitor over the calls the call limit holds places for.</summary>
    public CertificationAuthorityHangMonitor(
        CertificationAuthorityCallLimit callLimit,
        AdminConditionTrackers conditions,
        CorrelationContext correlation,
        TimeProvider clock)
    {
        _callLimit = callLimit;
        _hung = conditions.Track(AdminConditionPolicy.ClearOnAbsence, StringComparer.OrdinalIgnoreCase, AdminEvents.CertificationAuthorityCallHung);
        _correlation = correlation;
        _clock = clock;
    }

    /// <summary>Measures every Certification Authority's calls in flight, and raises or clears each one's condition.</summary>
    public void Measure()
    {
        IReadOnlyList<CallInFlight> calls = _callLimit.CallsInFlight();
        string correlationId = _correlation.Current;

        lock (_lock)
        {
            HashSet<string> stillHung = new(StringComparer.OrdinalIgnoreCase);

            foreach (IGrouping<string, CallInFlight> calling in calls.GroupBy(call => call.ConfigurationString, StringComparer.OrdinalIgnoreCase))
            {
                // On the monotonic clock: a clock set back must not make a hung call look young.
                List<CallInFlight> hung = [.. calling.Where(call => _clock.GetElapsedTime(call.StartedTimestamp) > HungAfter)];

                if (hung.Count == 0)
                {
                    continue;
                }

                // A condition already raised keeps the spelling it was first raised with, in its key
                // and its fields, so that the flood control sees one condition and its clear ends it.
                string key = AdminEventDefinition.ConditionKey(ConditionName, calling.Key);
                string condition = _hung.Conditions.FirstOrDefault(active => string.Equals(active, key, StringComparison.OrdinalIgnoreCase)) ?? key;

                // The condition began with the oldest call found hung, and stays dated so while any
                // call is, even once that one has ended.
                stillHung.Add(condition);
                _hung.Present(
                    new AdminConditionFact(condition) { Since = hung.Min(call => call.StartedAt) },
                    _ => new AdminConditionEvent(
                        AdminEvents.CertificationAuthorityCallHung,
                        correlationId,
                        [],
                        [ConfigurationStringOf(condition), AdminFieldValues.Number(hung.Count), AdminFieldValues.Number(calling.Count())]),
                    _ => Answered(condition, calls, correlationId));
            }

            foreach (string condition in _hung.Conditions.Where(condition => !stillHung.Contains(condition)))
            {
                _hung.Absent(condition, _ => Answered(condition, calls, correlationId));
            }
        }
    }

    private static AdminConditionEvent Answered(string condition, IReadOnlyList<CallInFlight> calls, string correlationId)
    {
        string configurationString = ConfigurationStringOf(condition);

        return new AdminConditionEvent(
            AdminEvents.CertificationAuthorityCallsAnswered,
            correlationId,
            [],
            [
                configurationString,
                AdminFieldValues.Number(calls.Count(call => string.Equals(call.ConfigurationString, configurationString, StringComparison.OrdinalIgnoreCase))),
            ]);
    }

    private static string ConfigurationStringOf(string condition) => condition[(ConditionName.Length + 1)..];
}
