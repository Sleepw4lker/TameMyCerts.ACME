using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// Asks this host's own DNS resolvers about the host's own domain every <see cref="Interval"/>,
/// and writes Admin Event 6423 once they have not answered <see cref="FailuresBeforeReported"/>
/// times in a row, 6424 once they answer again (ADR 0009).
/// </summary>
/// <remarks>
/// <para>
/// The ACME Server asks its resolvers for every Validation: for an <c>http-01</c> or
/// <c>tls-alpn-01</c> host's address, and for a zone's name servers. A resolver that does not
/// answer fails them all, and each such failure reads as the client's. So the resolvers are probed
/// on their own, with a name they must be able to answer for, the domain of an Active
/// Directory-joined host, rather than judged by client lookups: a client's slow or broken zone then
/// cannot raise the condition, and nothing about a client is counted.
/// </para>
/// <para>
/// A query that times out or cannot reach a resolver counts against them, and so does a SERVFAIL or
/// REFUSED answer: for the domain the host is joined to, either means the resolvers cannot serve the
/// name they must. NXDOMAIN and every other answer count as answered. A host with no DNS domain is
/// not probed; one that leaves its domain, or moves to another, clears the condition, with the
/// domain last probed, and starts the count again.
/// </para>
/// </remarks>
public sealed class ResolverSelfProbeWorkUnit(
    IDnsResolver resolver,
    IHostDomainName host,
    AdminConditionTrackers conditions,
    CorrelationContext correlation,
    TimeProvider clock) : IBackgroundWorkUnit
{
    /// <summary>How often the resolvers are asked.</summary>
    public static readonly TimeSpan Interval = TimeSpan.FromMinutes(1);

    /// <summary>How many probes in a row must go unanswered before the condition is reported.</summary>
    public const int FailuresBeforeReported = 3;

    /// <summary>The condition's key.</summary>
    public const string Condition = nameof(AdminEvents.DnsResolversNotAnswering);

    // The answers that count as not answering, with what the event says of each.
    private static readonly Dictionary<int, string> s_failingResponseCodes = new()
    {
        [DnsAnswer.ServerFailure] = "The resolvers answered SERVFAIL: they could not resolve the name.",
        [DnsAnswer.Refused] = "The resolvers answered REFUSED: they would not resolve the name.",
    };

    private readonly AdminConditionTracker _conditions = conditions.Track(
        AdminConditionPolicy.ClearOnAbsenceSince(AdminConditionCount.SinceReportedOnceWritten),
        StringComparer.Ordinal,
        AdminEvents.DnsResolversNotAnswering);
    private DateTimeOffset? _lastProbedAt;
    private string? _lastDomainName;
    private DateTimeOffset? _failingSince;
    private int _consecutiveFailures;

    /// <inheritdoc/>
    public string Name => "DNS resolver self-probe";

    /// <inheritdoc/>
    public async Task<BackgroundWorkUnitRun> RunAsync(CancellationToken cancellationToken)
    {
        DateTimeOffset now = clock.GetUtcNow();

        if (host.DomainName is not string domainName)
        {
            // The host has left its domain: there is no name left to probe, so whatever the
            // resolvers did for the old one is over.
            _failingSince = null;
            _consecutiveFailures = 0;

            if (_lastDomainName is string left)
            {
                _conditions.Absent(Condition, _ => Answering(left));
            }

            return BackgroundWorkUnitRun.NotDue;
        }

        if (!WorkSchedule.IsDue(_lastProbedAt, now, Interval))
        {
            return BackgroundWorkUnitRun.NotDue;
        }

        _lastProbedAt = now;

        if (_lastDomainName is string previous && previous != domainName)
        {
            // The host has moved to another domain: what the resolvers did for the old one is over,
            // and the new one is counted from its own first probe.
            _failingSince = null;
            _consecutiveFailures = 0;
            _conditions.Absent(Condition, _ => Answering(previous));
        }

        _lastDomainName = domainName;

        string? failure;

        try
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            DnsAnswer answer = await resolver.QueryAsync(domainName, DnsRecordType.A, cancellationToken).ConfigureAwait(false);
            failure = s_failingResponseCodes.GetValueOrDefault(answer.ResponseCode);
        }
        catch (DnsQueryException exception)
        {
            failure = exception.Message;
        }

        if (failure is not null)
        {
            _failingSince ??= now;
            _consecutiveFailures++;

            if (_consecutiveFailures >= FailuresBeforeReported)
            {
                AdminConditionEvent notAnswering = new(
                    AdminEvents.DnsResolversNotAnswering,
                    correlation.Current,
                    [],
                    [domainName, AdminFieldValues.Number(_consecutiveFailures), failure]);

                _conditions.Present(new AdminConditionFact(Condition) { Since = _failingSince.Value }, _ => notAnswering, _ => Answering(domainName));
            }

            return BackgroundWorkUnitRun.Ran;
        }

        _failingSince = null;
        _consecutiveFailures = 0;
        _conditions.Absent(Condition, _ => Answering(domainName));

        return BackgroundWorkUnitRun.Ran;
    }

    private AdminConditionEvent Answering(string domainName) =>
        new(AdminEvents.DnsResolversAnswering, correlation.Current, [], [domainName]);
}
