using System.Net;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// Checks that the Query Targets leave the Active Directory domain's own name servers reachable,
/// and raises Admin Event <see cref="AdminEvents.QueryTargetsExcludeDomainNameServers"/> when they
/// do not: with Active Directory-integrated DNS the domain controllers are the authoritative name
/// servers of every internal zone, so <c>dns-01</c> would fail for all of them (ADR 0045, ADR 0009).
/// </summary>
/// <remarks>
/// <para>
/// The domain is the one the host is a member of. Its name server records are asked of the host's
/// resolvers, as Validation asks them, and each name server's addresses are judged by
/// <see cref="ValidationTargetPolicy"/> as Query Targets. The condition is present when every one of
/// them is excluded, which is when Validation has no name server of the domain left to ask; a
/// deployment that excludes some of them still validates against the rest.
/// </para>
/// <para>
/// A check is a configuration check that needs no client: it runs when the ACME Server starts,
/// whenever the Validation settings are reloaded, and again from the background cycle
/// (<see cref="DomainNameServerCheckWorkUnit"/>), so that a check that could not resolve is retried
/// and a domain controller that moved is judged again. A host in no domain clears the condition. A
/// check that cannot resolve the name servers says so in the Diagnostic Log and leaves the condition
/// as the last check found it. Checks never overlap, and a check never throws.
/// </para>
/// <para>
/// Requests are coalesced: at most one check runs and at most one waits behind it, and a request
/// made while one is waiting joins it. One save of a settings file can signal a reload more than
/// once, and the reloads of a busy editing session should not each queue a round of DNS queries.
/// </para>
/// </remarks>
public sealed partial class DomainNameServerCheck : IDisposable
{
    private readonly IHostDomainName _hostDomain;
    private readonly IDnsResolver _resolver;
    private readonly ValidationTargetPolicy _targets;
    private readonly AdminConditionTracker _conditions;
    private readonly CorrelationContext _correlation;
    private readonly TimeProvider _clock;
    private readonly ILogger<DomainNameServerCheck> _logger;
    private readonly CoalescedRuns _runs;

    /// <summary>Creates the check; one for the process.</summary>
    public DomainNameServerCheck(
        IHostDomainName hostDomain,
        IDnsResolver resolver,
        ValidationTargetPolicy targets,
        AdminConditionTrackers conditions,
        CorrelationContext correlation,
        TimeProvider clock,
        ILogger<DomainNameServerCheck> logger)
    {
        _hostDomain = hostDomain;
        _resolver = resolver;
        _targets = targets;
        _conditions = conditions.Track(AdminConditionPolicy.ClearOnAbsence, StringComparer.Ordinal, AdminEvents.QueryTargetsExcludeDomainNameServers);
        _correlation = correlation;
        _clock = clock;
        _logger = logger;
        _runs = new CoalescedRuns(RunAsync);
    }

    /// <summary>The last check that ended, or null before the first has: when it ended and whether it reached a finding.</summary>
    public DomainNameServerCheckRun? LastRun { get; private set; }

    /// <summary>Whether a check is running now.</summary>
    public bool IsRunning => _runs.IsRunning;

    /// <summary>The condition key for a domain.</summary>
    public static string ConditionOf(string domainName) =>
        AdminEventDefinition.ConditionKey(nameof(AdminEvents.QueryTargetsExcludeDomainNameServers), domainName);

    /// <summary>
    /// Resolves the domain's name servers, judges their addresses against the Query Targets as they
    /// stand now, and raises or clears the condition. Waits for a check already running, and joins
    /// the check already waiting behind it rather than queueing another; the task ends when the
    /// check it started or joined has ended. <paramref name="cancellationToken"/> cancels the wait;
    /// it cancels the check only when this request started it, which every caller does with a token
    /// that is cancelled when the ACME Server stops. Throws nothing else.
    /// </summary>
    public Task CheckAsync(CancellationToken cancellationToken) => _runs.RunAsync(cancellationToken);

    /// <inheritdoc/>
    public void Dispose() => _runs.Dispose();

    private async Task RunAsync(CancellationToken cancellationToken)
    {
        bool concluded = false;

        try
        {
            using IDisposable scope = _correlation.Begin(CorrelationContext.NewIdentifier());

            string? domain = _hostDomain.DomainName is string name ? DnsAnswerReading.Canonical(name) : null;

            if (domain is null)
            {
                _conditions.Measured([]);
                concluded = true;

                return;
            }

            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            NameServers? found = await ResolveAsync(domain, cancellationToken).ConfigureAwait(false);

            if (found is null)
            {
                return;
            }

            List<IPAddress> excluded = [.. found.Addresses.Where(address => _targets.Refuses(address, ValidationTargetKind.Query) is not null)];

            concluded = true;

            if (excluded.Count < found.Addresses.Count)
            {
                _conditions.Measured([]);

                return;
            }

            string addresses = string.Join(' ', excluded);
            Log.AllExcluded(_logger, domain, addresses);
            _conditions.Measured([Finding(domain, found.Names, addresses)]);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // The ACME Server is stopping: nothing is left to report to.
        }
        catch (Exception exception)
        {
            // The resolvers did not answer, or answered something unreadable: nothing can be said
            // of the condition, so what the last check found stands.
            Log.NotChecked(_logger, exception);
        }
        finally
        {
            LastRun = new DomainNameServerCheckRun(_clock.GetUtcNow(), concluded);
        }
    }

    private AdminConditionFound Finding(string domain, IReadOnlyList<string> names, string excluded)
    {
        string correlationId = _correlation.Current;
        AdminConditionEvent raising = new(AdminEvents.QueryTargetsExcludeDomainNameServers, correlationId, [], [domain, string.Join(' ', names), excluded]);
        AdminConditionEvent clearing = new(AdminEvents.QueryTargetsIncludeDomainNameServers, correlationId, [], [domain]);

        // Stryker disable once Initializer: not strictly equivalent; the tracker dates a new condition by the same clock, read again a moment later with nothing in between, and Since is written to the second
        return new AdminConditionFound(new AdminConditionFact(ConditionOf(domain)) { Since = _clock.GetUtcNow() }, _ => raising, _ => clearing);
    }

    /// <summary>The domain's name server names and their addresses, or null when either is not found.</summary>
    private async Task<NameServers?> ResolveAsync(string domain, CancellationToken cancellationToken)
    {
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        DnsAnswer answer = await _resolver.QueryAsync(domain, DnsRecordType.Ns, cancellationToken).ConfigureAwait(false);
        List<string> names = [.. DnsAnswerReading.NameServersIn(answer, domain).Order(StringComparer.Ordinal)];

        if (names.Count is 0)
        {
            Log.NoNameServers(_logger, domain);

            return null;
        }

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        List<IPAddress> addresses = await DnsAnswerReading.AddressesOfAsync(_resolver, names, cancellationToken).ConfigureAwait(false);

        if (addresses.Count is 0)
        {
            Log.NoAddresses(_logger, domain);

            return null;
        }

        return new NameServers(names, [.. addresses.Distinct()]);
    }

    /// <summary>A domain's name server names, in name order, and every address they resolve to.</summary>
    private sealed record NameServers(IReadOnlyList<string> Names, IReadOnlyList<IPAddress> Addresses);

    private static partial class Log
    {
        [LoggerMessage(
            Level = LogLevel.Warning,
            Message = "Every address of the name servers of the domain {Domain} is excluded as a Query Target ({Addresses}), so dns-01 " +
                "fails for every zone they serve. Admin Event 6391 says what to change.")]
        public static partial void AllExcluded(ILogger logger, string domain, string addresses);

        [LoggerMessage(
            Level = LogLevel.Information,
            Message = "The domain {Domain} has no name server records, so its name servers could not be checked against the Query Targets.")]
        public static partial void NoNameServers(ILogger logger, string domain);

        [LoggerMessage(
            Level = LogLevel.Information,
            Message = "The name servers of the domain {Domain} have no addresses, so they could not be checked against the Query Targets.")]
        public static partial void NoAddresses(ILogger logger, string domain);

        [LoggerMessage(
            Level = LogLevel.Warning,
            Message = "The name servers of the host's domain could not be checked against the Query Targets; the last check's finding stands.")]
        public static partial void NotChecked(ILogger logger, Exception exception);
    }
}

/// <summary>How a <see cref="DomainNameServerCheck"/> ended.</summary>
/// <param name="EndedAt">When the check ended.</param>
/// <param name="Concluded">
/// Whether it reached a finding: false when the name servers or their addresses could not be
/// resolved, so that nothing could be said of the condition.
/// </param>
public sealed record DomainNameServerCheckRun(DateTimeOffset EndedAt, bool Concluded);
