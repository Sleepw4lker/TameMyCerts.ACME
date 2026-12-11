using DnsClient;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// The query policy behind <c>dns-01</c> Validation, applied to the DnsClient.NET client the
/// adapter queries with.
/// </summary>
/// <remarks>
/// Kept as a thing of its own, as <see cref="OutboundHttpPolicy"/> is, so that the numbers a
/// server owner's documentation states are asserted where they are decided. Which servers are
/// asked, and where a CNAME may lead, is decided by <see cref="DnsTxtLookup"/>.
/// </remarks>
public static class DnsQueryPolicy
{
    /// <summary>A CNAME chain is followed as far as a redirect chain is; ten is where a loop is called one.</summary>
    public const int MaximumCanonicalNames = 10;

    /// <summary>
    /// Per attempt, every query included. Longer than an HTTP attempt because a zone has several
    /// servers, asked in the same order on every attempt: with this budget a dozen of them can be
    /// down before the one that holds the record goes unasked. Retries, not a longer wait still,
    /// are how a slow network is accommodated; the schedule is the Validation engine's.
    /// </summary>
    public static readonly TimeSpan AttemptTimeout = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Per query. A server that is down must not use up the attempt on its own. Not retried: the
    /// next server, and the next attempt, are the retry.
    /// </summary>
    public static readonly TimeSpan QueryTimeout = TimeSpan.FromSeconds(2);

    /// <summary>
    /// Per attempt, the name server addresses asked for the record, counted across every zone a
    /// CNAME leads to, IPv4 first. Each address is asked over a connection of its own, and the zone
    /// of whoever ordered the certificate could otherwise name hundreds (ADR 0007).
    /// </summary>
    /// <remarks>
    /// Fifteen servers that never answer already use up the attempt's thirty seconds, so the cap
    /// only stops servers that answer at once, and wrongly. A zone with more addresses, such as an
    /// Active Directory-integrated zone loaded by more than sixteen domain controllers, is asked
    /// the next sixteen of its addresses, sorted by value, on each further attempt: attempt
    /// <c>n</c> starts at offset <c>16 × n</c> and wraps round (ADR 0007). The retry schedule
    /// therefore asks every address once it has as many attempts as the zone has sixteens; a record
    /// written to a domain controller that is not asked before the schedule ends has to replicate
    /// to one that is, and replication between sites is never waited for.
    /// </remarks>
    public const int MaximumNameServerAddresses = 16;

    /// <summary>
    /// Per attempt, the name server names whose addresses are looked up through the host's own
    /// resolvers, an A and an AAAA query each, counted across every zone a CNAME leads to. One zone
    /// has at most half of them looked up, so that a zone naming more still leaves room for the
    /// names of the zone its CNAME leads to (ADR 0007).
    /// </summary>
    /// <remarks>
    /// The Account's zone chooses its name server records, and the host's resolvers are, on a
    /// domain member, its domain controllers: without a cap, one attempt would have them resolve
    /// as many names as an answer can hold. Of a zone naming more than it may have looked up, the
    /// first in name order are looked up, the same on every attempt, so the addresses the sixteen
    /// rotate over stay the same between attempts. Sixty-four names give at least the sixty-four
    /// addresses the default retry schedule asks in turn; a zone naming more is not covered within
    /// one Challenge in any case.
    /// </remarks>
    public const int MaximumNameServerNames = 128;

    /// <summary>
    /// A client onto the resolvers this host is configured with. Nothing is cached, and no
    /// response code is an exception: what a server answered is Validation's to read.
    /// Over TCP only, so that a forged answer has to guess a connection's sequence number and the
    /// 16-bit query ID DnsClient draws from a non-cryptographic generator stops mattering (ADR 0007).
    /// Authoritative name servers are not asked through it: it keeps its connections for later,
    /// which is right for the host's own resolvers only (<see cref="DnsClientResolver"/>).
    /// </summary>
    public static ILookupClient CreateLookupClient() => new LookupClient(new LookupClientOptions
    {
        UseCache = false,
        Timeout = QueryTimeout,
        Retries = 0,
        ThrowDnsErrors = false,
        UseTcpOnly = true,
        UseTcpFallback = true,
    });

}
