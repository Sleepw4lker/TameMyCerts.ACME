using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// The egress aggregator: counts every Validation attempt on this ACME Server, retries included,
/// over a sliding window, and raises an Admin Event when the pattern says this host's own way out
/// is broken rather than any one client's host (ADR 0009).
/// </summary>
/// <remarks>
/// <para>
/// One failed attempt looks the same whether the ACME Server's firewall dropped or rejected the
/// packets or the client's host is down or not listening, so no single attempt raises anything. What tells them apart is breadth:
/// failures from several Accounts, to several networks, while hardly any connection is made. The
/// condition is a ratio of the attempts that connected, not the absence of any, so that an Account
/// succeeding against its own host cannot mask an outage for everyone else.
/// </para>
/// <list type="bullet">
/// <item>
/// <see cref="AdminEvents.ValidationConnectionsFailing"/>: attempts to Connection Targets that
/// failed to connect, unanswered or refused (<see cref="ValidationAttemptClasses.ConnectFailures"/>),
/// came from at least
/// <see cref="MinimumAccounts"/> Accounts and went to at least <see cref="MinimumNetworks"/>
/// networks, and fewer than <see cref="MaximumSuccessPercentage"/> percent of the attempts that
/// tried to connect did. Cleared once that share is reached again.
/// </item>
/// <item>
/// <see cref="AdminEvents.ValidationDnsQueriesFailing"/>: the same over the attempts that asked a
/// zone's authoritative name servers, by zones rather than networks: attempts that got
/// <see cref="ValidationAttemptClass.DnsNoAnswer"/> from at least <see cref="MinimumAccounts"/>
/// Accounts for at least <see cref="MinimumZones"/> zones, and fewer than
/// <see cref="MaximumSuccessPercentage"/> percent of them answered. Cleared once that share is
/// reached again.
/// </item>
/// <item>
/// <see cref="AdminEvents.ValidationIpv6ConnectionsFailing"/>: an IPv6 connection failed and the
/// IPv4 one after it was made, for at least <see cref="MinimumFallbackTargets"/> hosts, and no IPv6
/// connection was made at all. Cleared by the next IPv6 connection made.
/// </item>
/// </list>
/// <para>
/// Each clears too, as <see cref="Resolutions.NothingMeasured"/> rather than
/// <see cref="Resolutions.Recovered"/>, once a full <see cref="Window"/> passes without an attempt
/// of its kind: a connection attempt, a query, or an attempt that tried IPv6. Otherwise a condition
/// whose clients stopped, or narrowed to one Account that keeps failing and then stopped, would be
/// neither raised nor cleared and repeated by the flood control for good. If the attempts return
/// and still fail, it is raised again as a new beginning.
/// </para>
/// <para>
/// The window, the condition module's <see cref="AdminConditionWindow{T}"/> over a
/// <see cref="AdminConditionPolicy.SlidingWindow"/> of <see cref="Window"/>, is kept in memory, per
/// node, as the flood control's state is; it is measured whenever
/// an attempt is counted, and by the background cycle through <see cref="Measure"/>, so that a
/// window with no attempts at all is measured too. The values are constants recorded in ADR 0009,
/// not settings.
/// </para>
/// <para>
/// Each attempt it is handed is written to the Diagnostic Log at Information under this class's
/// category, with its class, its address, how an earlier address failed and the zone it asked:
/// the detail the Admin Events name, which an administrator reads by raising the
/// <c>TameMyCerts.Acme.Validation</c> category for a while.
/// </para>
/// </remarks>
public sealed partial class ValidationEgressMonitor
{
    /// <summary>How far back the attempts counted go.</summary>
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(15);

    /// <summary>The fewest distinct Accounts the failures must come from: fewer is a client's problem, not this host's.</summary>
    public const int MinimumAccounts = 3;

    /// <summary>The fewest distinct networks, an IPv4 /24 or an IPv6 /48, failed connections must go to.</summary>
    public const int MinimumNetworks = 3;

    /// <summary>The fewest distinct zones unanswered queries must be for.</summary>
    public const int MinimumZones = 3;

    /// <summary>The fewest distinct hosts an IPv6 connection must have failed for, the IPv4 one after it made.</summary>
    public const int MinimumFallbackTargets = 3;

    /// <summary>A condition is raised below this share of attempts that connected or were answered, in percent, and cleared at it.</summary>
    public const int MaximumSuccessPercentage = 10;

    /// <summary>The prefix length an IPv4 network is counted by.</summary>
    public const int Ipv4NetworkPrefixLength = 24;

    /// <summary>The prefix length an IPv6 network is counted by.</summary>
    public const int Ipv6NetworkPrefixLength = 48;

    /// <summary>The key of <see cref="AdminEvents.ValidationConnectionsFailing"/>.</summary>
    public const string ConnectionsCondition = nameof(AdminEvents.ValidationConnectionsFailing);

    /// <summary>The key of <see cref="AdminEvents.ValidationDnsQueriesFailing"/>.</summary>
    public const string DnsQueriesCondition = nameof(AdminEvents.ValidationDnsQueriesFailing);

    /// <summary>The key of <see cref="AdminEvents.ValidationIpv6ConnectionsFailing"/>.</summary>
    public const string Ipv6ConnectionsCondition = nameof(AdminEvents.ValidationIpv6ConnectionsFailing);

    /// <summary>Why a condition of this monitor ended: the <see cref="AdminFieldNames.Resolution"/> of events 6441, 6443 and 6445.</summary>
    public static class Resolutions
    {
        /// <summary>Attempts of the condition's kind succeeded again, in the share that clears it.</summary>
        public const string Recovered = "Recovered";

        /// <summary>A full <see cref="Window"/> passed with no attempt of the condition's kind, so nothing shows whether it holds.</summary>
        public const string NothingMeasured = "NothingMeasured";
    }

    private readonly AdminConditionTracker _connections;
    private readonly AdminConditionTracker _dnsQueries;
    private readonly AdminConditionTracker _ipv6Connections;
    private readonly TimeProvider _clock;
    private readonly ILogger<ValidationEgressMonitor> _logger;
    private readonly Lock _lock = new();
    private readonly AdminConditionWindow<Counted> _window = new(AdminConditionPolicy.SlidingWindow(Window), counted => counted.At);

    /// <summary>Creates the aggregator, with a tracker for each of its conditions.</summary>
    public ValidationEgressMonitor(AdminConditionTrackers conditions, TimeProvider clock, ILogger<ValidationEgressMonitor> logger)
    {
        _connections = conditions.Track(AdminConditionPolicy.ClearOnAbsence, StringComparer.Ordinal, AdminEvents.ValidationConnectionsFailing);
        _dnsQueries = conditions.Track(AdminConditionPolicy.ClearOnAbsence, StringComparer.Ordinal, AdminEvents.ValidationDnsQueriesFailing);
        _ipv6Connections = conditions.Track(AdminConditionPolicy.ClearOnAbsence, StringComparer.Ordinal, AdminEvents.ValidationIpv6ConnectionsFailing);
        _clock = clock;
        _logger = logger;
    }

    /// <summary>
    /// Counts one attempt, and measures the window it now ends: raises each condition the window
    /// shows, and clears each one it shows has ended or no longer holds any attempt of its kind for.
    /// Never throws: the flood control does not.
    /// </summary>
    /// <param name="attempt">The attempt.</param>
    public void Record(ValidationAttemptRecord attempt)
    {
        ArgumentNullException.ThrowIfNull(attempt);

        DateTimeOffset now = _clock.GetUtcNow();
        ChallengeValidationOutcome outcome = attempt.Outcome;

        if (_logger.IsEnabled(LogLevel.Information))
        {
            string attemptClass = outcome.Class.ToWireName();
            string address = outcome.Address?.ToString() ?? AdminFieldValues.NotApplicable;
            string earlierAddressFailure = outcome.EarlierAddressFailure?.ToWireName() ?? AdminFieldValues.NotApplicable;

            Log.Attempted(
                _logger,
                attempt.ChallengeId,
                attempt.ChallengeType,
                attempt.Identifier,
                attempt.AccountId,
                attemptClass,
                address,
                earlierAddressFailure,
                outcome.Zone ?? AdminFieldValues.NotApplicable);
        }

        lock (_lock)
        {
            _window.Slide(now);

            // An attempt that reached no Validation Target says nothing about the way out.
            bool counts = outcome.Class is not ValidationAttemptClass.Other;

            if (counts)
            {
                _window.Add(new Counted(now, attempt));
            }

            ClearUnmeasured();

            if (!counts)
            {
                return;
            }

            if (outcome.Zone is null)
            {
                MeasureConnections(attempt.CorrelationId);
                MeasureIpv6(attempt.CorrelationId);
            }
            else
            {
                MeasureDnsQueries(attempt.CorrelationId);
            }
        }
    }

    /// <summary>
    /// Measures the window as it stands, with no attempt counted: clears, as
    /// <see cref="Resolutions.NothingMeasured"/>, each condition whose kind of attempt the window
    /// no longer holds. The background cycle calls it, because Validation that has stopped makes no
    /// attempt that could. Never throws: the flood control does not.
    /// </summary>
    public void Measure()
    {
        DateTimeOffset now = _clock.GetUtcNow();

        lock (_lock)
        {
            _window.Slide(now);
            ClearUnmeasured();
        }
    }

    /// <summary>
    /// Clears each condition a full <see cref="Window"/> has passed without an attempt of its kind
    /// for: a condition is raised only by attempts of its kind, so a window that holds none of them
    /// began after the last one. What is measured cannot tell whether the cause was fixed; the
    /// condition is raised again as a new beginning if the attempts return and still fail.
    /// </summary>
    private void ClearUnmeasured()
    {
        if (!_window.Entries.Any(counted => counted.Outcome.Zone is null))
        {
            _connections.Absent(ConnectionsCondition, _ => ConnectionsRestored(CorrelationContext.None, 0, 0, Resolutions.NothingMeasured));
        }

        if (!_window.Entries.Any(counted => counted.Outcome.Zone is not null))
        {
            _dnsQueries.Absent(DnsQueriesCondition, _ => DnsQueriesRestored(CorrelationContext.None, 0, 0, Resolutions.NothingMeasured));
        }

        if (!_window.Entries.Any(TriedIpv6))
        {
            _ipv6Connections.Absent(Ipv6ConnectionsCondition, _ => Ipv6ConnectionsRestored(CorrelationContext.None, 0, Resolutions.NothingMeasured));
        }
    }

    /// <summary>
    /// Whether the attempt tried IPv6: it went to an IPv6 address, or to an IPv4 address after an
    /// earlier one failed, which was an IPv6 address, the only one <see cref="AddressFallback"/>
    /// tries before an IPv4 one.
    /// </summary>
    private static bool TriedIpv6(Counted counted) => counted.Outcome.Address?.AddressFamily switch
    {
        AddressFamily.InterNetworkV6 => true,
        AddressFamily.InterNetwork => counted.Outcome.EarlierAddressFailure is not null,
        _ => false,
    };

    private void MeasureConnections(string correlationId)
    {
        List<Counted> tried = [.. _window.Entries.Where(counted => counted.Outcome.Zone is null)];
        List<Counted> failed = [.. tried.Where(counted => ValidationAttemptClasses.ConnectFailures.Contains(counted.Outcome.Class))];
        int connected = tried.Count(counted => ValidationAttemptClasses.Connected.Contains(counted.Outcome.Class));
        bool scarce = IsScarce(connected, tried.Count);
        int networks = failed.Select(counted => NetworkOf(counted.Outcome.Address)).OfType<string>().Distinct(StringComparer.Ordinal).Count();

        if (scarce && Accounts(failed) >= MinimumAccounts && networks >= MinimumNetworks)
        {
            AdminConditionEvent failing = new(
                AdminEvents.ValidationConnectionsFailing,
                correlationId,
                SamplesOf(failed),
                [
                    AdminFieldValues.Number(tried.Count),
                    AdminFieldValues.Number(connected),
                    AdminFieldValues.Number(failed.Count),
                    AdminFieldValues.Number(Accounts(failed)),
                    AdminFieldValues.Number(networks),
                    ClassesOf(failed.Select(counted => counted.Outcome.Class)),
                ]);

            _connections.Present(
                FactOf(ConnectionsCondition, failed),
                _ => failing,
                _ => ConnectionsRestored(correlationId, tried.Count, connected, Resolutions.Recovered));

            // Stryker disable once Statement: the condition is raised only while the window is scarce, and the clearing below runs only when it is not, so falling through does nothing
            return;
        }

        if (!scarce)
        {
            _connections.Absent(ConnectionsCondition, _ => ConnectionsRestored(correlationId, tried.Count, connected, Resolutions.Recovered));
        }
    }

    private void MeasureDnsQueries(string correlationId)
    {
        List<Counted> asked = [.. _window.Entries.Where(counted => counted.Outcome.Zone is not null)];
        List<Counted> failed = [.. asked.Where(counted => counted.Outcome.Class is ValidationAttemptClass.DnsNoAnswer)];
        int answered = asked.Count(counted => counted.Outcome.Class is ValidationAttemptClass.DnsAnswer or ValidationAttemptClass.Success);
        bool scarce = IsScarce(answered, asked.Count);
        int zones = failed.Select(counted => counted.Outcome.Zone).Distinct(StringComparer.OrdinalIgnoreCase).Count();

        if (scarce && Accounts(failed) >= MinimumAccounts && zones >= MinimumZones)
        {
            AdminConditionEvent failing = new(
                AdminEvents.ValidationDnsQueriesFailing,
                correlationId,
                SamplesOf(failed),
                [
                    AdminFieldValues.Number(asked.Count),
                    AdminFieldValues.Number(answered),
                    AdminFieldValues.Number(failed.Count),
                    AdminFieldValues.Number(Accounts(failed)),
                    AdminFieldValues.Number(zones),
                    ClassesOf(failed.Select(counted => counted.Outcome.Class)),
                ]);

            _dnsQueries.Present(
                FactOf(DnsQueriesCondition, failed),
                _ => failing,
                _ => DnsQueriesRestored(correlationId, asked.Count, answered, Resolutions.Recovered));

            // Stryker disable once Statement: the condition is raised only while the window is scarce, and the clearing below runs only when it is not, so falling through does nothing
            return;
        }

        if (!scarce)
        {
            _dnsQueries.Absent(DnsQueriesCondition, _ => DnsQueriesRestored(correlationId, asked.Count, answered, Resolutions.Recovered));
        }
    }

    private void MeasureIpv6(string correlationId)
    {
        List<Counted> connected = [.. _window.Entries.Where(counted => counted.Outcome.Zone is null && ValidationAttemptClasses.Connected.Contains(counted.Outcome.Class))];
        List<Counted> fellBack = [.. connected.Where(counted => counted.Outcome.EarlierAddressFailure is not null && counted.Outcome.Address?.AddressFamily is AddressFamily.InterNetwork)];
        int overIpv6 = connected.Count(counted => counted.Outcome.Address?.AddressFamily is AddressFamily.InterNetworkV6);
        int targets = fellBack.Select(counted => counted.Attempt.Identifier).Distinct(StringComparer.OrdinalIgnoreCase).Count();

        if (overIpv6 is 0 && targets >= MinimumFallbackTargets)
        {
            AdminConditionEvent failing = new(
                AdminEvents.ValidationIpv6ConnectionsFailing,
                correlationId,
                SamplesOf(fellBack),
                [
                    AdminFieldValues.Number(fellBack.Count),
                    AdminFieldValues.Number(targets),
                    AdminFieldValues.Number(Accounts(fellBack)),
                    ClassesOf(fellBack.Select(counted => counted.Outcome.EarlierAddressFailure!.Value)),
                ]);

            _ipv6Connections.Present(
                FactOf(Ipv6ConnectionsCondition, fellBack),
                _ => failing,
                _ => Ipv6ConnectionsRestored(correlationId, overIpv6, Resolutions.Recovered));

            // Stryker disable once Statement: the condition is raised only while no connection went over IPv6, and the clearing below runs only when one did, so falling through does nothing
            return;
        }

        if (overIpv6 > 0)
        {
            _ipv6Connections.Absent(Ipv6ConnectionsCondition, _ => Ipv6ConnectionsRestored(correlationId, overIpv6, Resolutions.Recovered));
        }
    }

    /// <summary>Whether fewer than <see cref="MaximumSuccessPercentage"/> percent of the attempts succeeded.</summary>
    private static bool IsScarce(int succeeded, int attempts) => succeeded * 100 < attempts * MaximumSuccessPercentage;

    private static int Accounts(List<Counted> counted) =>
        counted.Select(entry => entry.Attempt.AccountId).Distinct(StringComparer.Ordinal).Count();

    /// <summary>
    /// A condition counted from many attempts, dated by the earliest of them when it begins; once it
    /// is active, its tracker keeps that beginning.
    /// </summary>
    private static AdminConditionFact FactOf(string condition, List<Counted> failed) =>
        new(condition) { Since = failed.Min(counted => counted.At) };

    /// <summary>
    /// The samples of a condition counted from many attempts: the latest failure of each Account
    /// first, so that they come from as many Accounts as there are.
    /// </summary>
    private static List<string> SamplesOf(List<Counted> failed) =>
        [
            .. failed
                .AsEnumerable()
                .Reverse()
                .DistinctBy(counted => counted.Attempt.AccountId, StringComparer.Ordinal)
                .Select(counted => counted.Attempt.AuthorizationId),
        ];

    private static AdminConditionEvent ConnectionsRestored(string correlationId, int tried, int connected, string resolution) =>
        new(AdminEvents.ValidationConnectionsRestored, correlationId, [], [AdminFieldValues.Number(tried), AdminFieldValues.Number(connected), resolution]);

    private static AdminConditionEvent DnsQueriesRestored(string correlationId, int asked, int answered, string resolution) =>
        new(AdminEvents.ValidationDnsQueriesRestored, correlationId, [], [AdminFieldValues.Number(asked), AdminFieldValues.Number(answered), resolution]);

    private static AdminConditionEvent Ipv6ConnectionsRestored(string correlationId, int overIpv6, string resolution) =>
        new(AdminEvents.ValidationIpv6ConnectionsRestored, correlationId, [], [AdminFieldValues.Number(overIpv6), resolution]);

    /// <summary>Each class with its count, in the order the classes are declared: <c>connect-timeout=12 host-unreachable=3</c>.</summary>
    private static string ClassesOf(IEnumerable<ValidationAttemptClass> classes) => string.Join(
        ' ',
        classes
            .GroupBy(attemptClass => attemptClass)
            .OrderBy(group => group.Key)
            .Select(group => $"{group.Key.ToWireName()}={AdminFieldValues.Number(group.Count())}"));

    /// <summary>
    /// The network an address is counted in: its IPv4 /24 or its IPv6 /48, an IPv4-mapped IPv6
    /// address in the IPv4 /24 it wraps. Null when the attempt did not say.
    /// </summary>
    internal static string? NetworkOf(IPAddress? address)
    {
        if (address is null)
        {
            return null;
        }

        IPAddress network = ClientAddress.Network(address, Ipv4NetworkPrefixLength, Ipv6NetworkPrefixLength);
        int prefixLength = network.AddressFamily is AddressFamily.InterNetwork ? Ipv4NetworkPrefixLength : Ipv6NetworkPrefixLength;

        return $"{network}/{AdminFieldValues.Number(prefixLength)}";
    }

    private static partial class Log
    {
        [LoggerMessage(
            Level = LogLevel.Information,
            Message = "Challenge {ChallengeId} ({ChallengeType}) for {Identifier} of Account {AccountId} was attempted and ended as " +
                "{AttemptClass}: address {Address}, an earlier address failing as {EarlierAddressFailure}, zone {Zone}.")]
        public static partial void Attempted(
            ILogger logger,
            string challengeId,
            string challengeType,
            string identifier,
            string accountId,
            string attemptClass,
            string address,
            string earlierAddressFailure,
            string zone);
    }

    /// <summary>An attempt in the window, and when it was counted.</summary>
    private sealed record Counted(DateTimeOffset At, ValidationAttemptRecord Attempt)
    {
        public ChallengeValidationOutcome Outcome => Attempt.Outcome;
    }
}
