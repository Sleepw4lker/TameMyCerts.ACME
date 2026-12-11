using System.Net;
using System.Net.Sockets;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// What a DNS challenge makes of the TXT records it finds at the name it looks up: the part of
/// <see cref="DnsTxtLookup"/> that differs between <c>dns-01</c> and <c>dns-persist-01</c>.
/// </summary>
internal interface ITxtRecordJudge
{
    /// <summary>
    /// The outcome when these records settle the Validation, or <see langword="null"/> when they
    /// do not, in which case the other name servers of the zone are asked.
    /// </summary>
    /// <param name="texts">The TXT records an authoritative server holds at the name.</param>
    ChallengeValidationOutcome? Accepts(IReadOnlyList<string> texts);

    /// <summary>Why records that were found, and not accepted, do not prove control.</summary>
    /// <param name="texts">The TXT records an authoritative server holds at the name, at least one.</param>
    /// <param name="where">Where they were read, worded for the message: the name, the server and the zone.</param>
    ChallengeValidationOutcome Rejects(IReadOnlyList<string> texts, string where);
}

/// <summary>
/// The query path both DNS challenges share (ADR 0007): reads the TXT records at a name from the
/// zone's authoritative name servers, never through a cache, and leaves it to an
/// <see cref="ITxtRecordJudge"/> to say whether they prove control.
/// </summary>
/// <remarks>
/// <para>
/// Which servers those are is found by asking the host's own resolvers for name server records,
/// walking up from the name until a name answers with some; name server records and their
/// addresses are stable, and a cache is the right place to read them from. Each server is then
/// asked for the record with recursion not desired, IPv4 addresses first, and the first one holding
/// what the judge accepts is enough: with Active Directory-integrated DNS every domain controller
/// is authoritative and a record reaches them one replication at a time.
/// </para>
/// <para>
/// A CNAME at the name is followed to the target's own authoritative servers, because the
/// target clients document delegating <c>_acme-challenge</c> to a zone the server owner controls.
/// Whatever the first server appended for the target is ignored: a server that also recurses
/// appends what it cached. Up to ten CNAME records are followed, as redirects are.
/// </para>
/// <para>
/// A name server's address comes from a chain the Account's own zone delegates, so it goes through
/// <see cref="ValidationTargetPolicy"/> like any other Validation Target before a query is sent to
/// it (ADR 0044) — as a <see cref="ValidationTargetKind.Query"/> target, which a deployment bounds
/// separately from the hosts it connects to, because with Active Directory-integrated DNS these
/// are its domain controllers (ADR 0045). A zone whose name servers all resolve to addresses this
/// ACME Server will not query cannot be validated, which is a <c>dns</c> problem like any other.
/// </para>
/// <para>
/// One attempt has thirty seconds in total, on the clock the lookup is given, because a zone has
/// several servers and the ones that are down are asked before the one that holds the record.
/// Retries, not a longer wait, accommodate a slow network. It asks at most sixteen name server
/// addresses, across every zone a CNAME leads to, because each is a connection of its own to a
/// server the Account's zone chose.
/// A zone with more addresses than that is asked a different sixteen on each attempt, in turn over
/// its addresses sorted by value, so that the retry schedule reaches a record written to any of
/// them without waiting for replication (ADR 0007).
/// </para>
/// <para>
/// The host's resolvers are asked for the addresses of at most 128 name server names in one
/// attempt, across every zone a CNAME leads to, and of at most sixty-four of one zone's: the first
/// in name order, so that the addresses the sixteen rotate over stay the same between attempts.
/// </para>
/// </remarks>
internal sealed class DnsTxtLookup(IDnsResolver resolver, ValidationTargetPolicy targets, TimeProvider clock)
{
    private static readonly Dictionary<int, string> s_responseCodeNames = new Dictionary<int, string>
    {
        [DnsAnswer.ServerFailure] = "SERVFAIL",
        [DnsAnswer.Refused] = "REFUSED",
    };

    /// <summary>Looks the name up within one attempt's time, and turns what goes wrong in DNS into an outcome.</summary>
    /// <param name="name">The name the record is published under.</param>
    /// <param name="judge">What the records found there have to hold.</param>
    /// <param name="attemptNumber">Which attempt at the Challenge this is, from zero; it chooses which of a large zone's addresses are asked.</param>
    /// <param name="cancellationToken">Stops the attempt.</param>
    public async Task<ChallengeValidationOutcome> ValidateAsync(
        string name,
        ITxtRecordJudge judge,
        int attemptNumber,
        CancellationToken cancellationToken)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(attemptNumber);

        using ValidationAttemptBudget budget = new(clock, DnsQueryPolicy.AttemptTimeout, cancellationToken);

        try
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            return await LookupAsync(name, judge, attemptNumber, budget).ConfigureAwait(false);
        }
        catch (Exception exception) when (
            exception is DnsQueryException or OperationCanceledException
            && budget.Classify(exception) is { CutOff: not ValidationAttemptCutOff.Caller } ended)
        {
            if (exception is DnsQueryException)
            {
                // Only a failure of the host's own resolvers gets here, an authoritative name server's
                // being caught where it is asked: no Query Target failed, so the attempt is classed as
                // neither an answer nor the lack of one.
                // The message may list this host's own resolvers, so only the failure's class is
                // passed on, and the exception goes to the Diagnostic Log (ADR 0086).
                return ChallengeValidationOutcome.Failure(
                    AcmeProblemTypes.Dns,
                    $"Looking up {name} failed: {ended.Detail}.",
                    exception);
            }

            return ChallengeValidationOutcome.Failure(
                AcmeProblemTypes.Dns,
                $"Looking up {name} timed out after {DnsQueryPolicy.AttemptTimeout.TotalSeconds:0} seconds.") with
            {
                Class = ended.Class,
                Zone = budget.Zone,
            };
        }
    }

    private async Task<ChallengeValidationOutcome> LookupAsync(
        string challengeName,
        ITxtRecordJudge judge,
        int attemptNumber,
        ValidationAttemptBudget budget)
    {
        string name = challengeName;
        int unasked = DnsQueryPolicy.MaximumNameServerAddresses;
        int unresolved = DnsQueryPolicy.MaximumNameServerNames;

        for (int followed = 0; ; followed++)
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            Zone? zone = await FindZoneAsync(name, budget.Token).ConfigureAwait(false);

            if (zone is null)
            {
                return ChallengeValidationOutcome.Failure(
                    AcmeProblemTypes.Dns,
                    $"No name server records exist for {name} or any name above it, so no authoritative name server could be asked.");
            }

            if (unresolved is 0)
            {
                return ChallengeValidationOutcome.Failure(
                    AcmeProblemTypes.Dns,
                    $"Looking up {challengeName} resolved {DnsQueryPolicy.MaximumNameServerNames} name server names " +
                    $"before reaching the name servers for {zone.Apex}, and resolves no more in one attempt.");
            }

            IReadOnlyList<string> looked = NamesToResolve(zone.NameServers, unresolved);
            unresolved -= looked.Count;

            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            IReadOnlyList<IPAddress> resolved = Sorted(await DnsAnswerReading.AddressesOfAsync(resolver, looked, budget.Token).ConfigureAwait(false));

            if (resolved.Count is 0)
            {
                return ChallengeValidationOutcome.Failure(
                    AcmeProblemTypes.Dns,
                    $"None of the name servers for {zone.Apex} ({string.Join(", ", zone.NameServers)}) has an address.");
            }

            IReadOnlyList<IPAddress> servers = targets.Permitted(resolved, ValidationTargetKind.Query);

            if (servers.Count is 0)
            {
                return ChallengeValidationOutcome.Refused(
                    AcmeProblemTypes.Dns,
                    $"The name servers for {zone.Apex} ({string.Join(", ", zone.NameServers)}) resolve only to " +
                    "addresses this ACME Server does not query.");
            }

            if (unasked is 0)
            {
                return ChallengeValidationOutcome.Failure(
                    AcmeProblemTypes.Dns,
                    $"Looking up {challengeName} asked {DnsQueryPolicy.MaximumNameServerAddresses} name server addresses " +
                    $"before reaching the name servers for {zone.Apex}, and asks no more in one attempt.");
            }

            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            ZoneReading reading = await ReadAsync(zone, Subset(servers, unasked, attemptNumber), name, judge, budget)
                .ConfigureAwait(false);
            unasked -= reading.Asked;

            if (reading.CanonicalName is null)
            {
                return reading.Outcome!;
            }

            if (followed == DnsQueryPolicy.MaximumCanonicalNames)
            {
                return ChallengeValidationOutcome.Failure(
                    AcmeProblemTypes.Dns,
                    $"Looking up {challengeName} followed more than {DnsQueryPolicy.MaximumCanonicalNames} CNAME records.");
            }

            name = reading.CanonicalName;
        }
    }

    /// <summary>Asks each of the zone's servers it is given for the record until one holds it, or notes where a CNAME leads instead.</summary>
    private async Task<ZoneReading> ReadAsync(
        Zone zone,
        IReadOnlyList<IPAddress> servers,
        string name,
        ITxtRecordJudge judge,
        ValidationAttemptBudget budget)
    {
        // What a server answered is the useful message; that another server was down is not.
        ChallengeValidationOutcome? answered = null;
        ChallengeValidationOutcome? unreachable = null;
        int asked = 0;
        budget.Asking(zone.Apex);

        foreach (IPAddress server in servers)
        {
            DnsAnswer answer;
            asked++;

            try
            {
                answer = await resolver.QueryServerAsync(server, name, DnsRecordType.Txt, budget.Token).ConfigureAwait(false);
            }
            catch (DnsQueryException exception)
            {
                ValidationAttemptEnd ended = budget.Classify(exception);
                unreachable ??= InZone(
                    ChallengeValidationOutcome.Failure(
                        AcmeProblemTypes.Dns,
                        $"Name server {server} for {zone.Apex} did not answer the query for {name}: {ended.Detail}.",
                        exception),
                    ended.Class,
                    zone);

                continue;
            }

            budget.Answered();

            // A server the name server records point at but which does not hold the zone — the
            // records went stale — answers from its cache or with a referral. Neither is what
            // ADR 0007 asks for, and either would pass off "nothing here" as the zone's answer.
            if (!answer.Authoritative)
            {
                answered ??= InZone(
                    ChallengeValidationOutcome.Failure(
                        AcmeProblemTypes.Dns,
                        $"Name server {server} for {zone.Apex} answered the query for {name} without authority for the zone; " +
                        "the name server records may be stale."),
                    ValidationAttemptClass.DnsAnswer,
                    zone);

                continue;
            }

            List<string> texts = [.. DnsAnswerReading.RecordsAt(answer, name, DnsRecordType.Txt)];

            if (judge.Accepts(texts) is { } accepted)
            {
                return new ZoneReading(InZone(accepted, ValidationAttemptClass.Success, zone), null, asked);
            }

            string? canonicalName = DnsAnswerReading.RecordsAt(answer, name, DnsRecordType.Cname).FirstOrDefault();

            if (canonicalName is not null)
            {
                return new ZoneReading(null, DnsAnswerReading.Canonical(canonicalName), asked);
            }

            answered ??= InZone(Judge(zone, server, name, answer.ResponseCode, texts, judge), ValidationAttemptClass.DnsAnswer, zone);
        }

        return new ZoneReading(answered ?? unreachable, null, asked);
    }

    /// <summary>An outcome read from the zone's own name servers, with its class and the zone.</summary>
    private static ChallengeValidationOutcome InZone(ChallengeValidationOutcome outcome, ValidationAttemptClass attemptClass, Zone zone) =>
        outcome with { Class = attemptClass, Zone = zone.Apex };

    private static ChallengeValidationOutcome Judge(
        Zone zone,
        IPAddress server,
        string name,
        int responseCode,
        List<string> texts,
        ITxtRecordJudge judge)
    {
        if (responseCode is not (DnsAnswer.NoError or DnsAnswer.NameError))
        {
            string described = s_responseCodeNames.TryGetValue(responseCode, out string? known)
                ? known
                : $"DNS response code {responseCode}";

            return ChallengeValidationOutcome.Failure(
                AcmeProblemTypes.Dns,
                $"Name server {server} for {zone.Apex} answered the query for {name} with {described}.");
        }

        if (texts.Count is 0)
        {
            return ChallengeValidationOutcome.Failure(
                AcmeProblemTypes.Unauthorized,
                $"No TXT record exists at {name} on name server {server} for {zone.Apex}.");
        }

        return judge.Rejects(texts, $"{name} on name server {server} for {zone.Apex}");
    }

    /// <summary>Walks up from the name until one answers with name server records of its own: that is the zone.</summary>
    private async Task<Zone?> FindZoneAsync(string name, CancellationToken cancellationToken)
    {
        for (string candidate = name; ; candidate = candidate[(candidate.IndexOf('.') + 1)..])
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            DnsAnswer answer = await resolver.QueryAsync(candidate, DnsRecordType.Ns, cancellationToken).ConfigureAwait(false);
            List<string> nameServers = [.. DnsAnswerReading.NameServersIn(answer, candidate)];

            if (nameServers.Count > 0)
            {
                return new Zone(candidate, nameServers);
            }

            if (!candidate.Contains('.'))
            {
                return null;
            }
        }
    }

    /// <summary>
    /// The name server names of a zone whose addresses this attempt looks up: all of them when they
    /// fit both the zone's share of the cap and what is left of it; otherwise as many as fit, the
    /// first in name order, so that the same ones are looked up on every attempt (ADR 0007).
    /// </summary>
    private static IReadOnlyList<string> NamesToResolve(IReadOnlyList<string> names, int unresolved)
    {
        int fitting = Math.Min(DnsQueryPolicy.MaximumNameServerNames / 2, unresolved);

        if (names.Count <= fitting)
        {
            return names;
        }

        return [.. names.Order(StringComparer.Ordinal).Take(fitting)];
    }

    /// <summary>The name server addresses, each once, IPv4 first.</summary>
    private static IReadOnlyList<IPAddress> Sorted(List<IPAddress> addresses)
    {
        // Sorted by value, not left in the order the host's resolver gave: a resolver that rotates
        // the records would otherwise choose a different subset on every attempt (ADR 0007).
        return
        [
            .. addresses
                .Distinct()
                .OrderBy(IsIPv6)
                .ThenBy(address => Convert.ToHexString(address.GetAddressBytes()), StringComparer.Ordinal),
        ];
    }

    /// <summary>
    /// The addresses of a zone this attempt asks: all of them when they fit what is left of the cap;
    /// otherwise as many as fit, from an offset of sixteen times the attempt number, wrapping round
    /// the sorted list, so that the attempts of the retry schedule ask every address in turn
    /// (ADR 0007). IPv4 addresses are still asked first within that subset.
    /// </summary>
    private static IReadOnlyList<IPAddress> Subset(IReadOnlyList<IPAddress> servers, int unasked, int attemptNumber)
    {
        if (servers.Count <= unasked)
        {
            return servers;
        }

        int offset = (int)((long)DnsQueryPolicy.MaximumNameServerAddresses * attemptNumber % servers.Count);

        return [.. Enumerable.Range(offset, unasked).Select(index => servers[index % servers.Count]).OrderBy(IsIPv6)];
    }

    private static bool IsIPv6(IPAddress address) => address.AddressFamily is AddressFamily.InterNetworkV6;

    private sealed record Zone(string Apex, IReadOnlyList<string> NameServers);

    /// <summary>What reading a zone found: an outcome, or else the name a CNAME led to; and how many of its addresses were asked.</summary>
    private sealed record ZoneReading(ChallengeValidationOutcome? Outcome, string? CanonicalName, int Asked);
}
