using System.Net;

namespace TameMyCerts.Acme.Validation.Ports;

/// <summary>
/// The port onto DNS, used by <c>dns-01</c> Validation.
/// </summary>
/// <remarks>
/// ADR 0007: Validation reads the challenge record from the zone's authoritative servers directly,
/// bypassing caches entirely, so that a server owner's record is seen as soon as they publish it.
/// Finding those servers, and following a CNAME to another zone, is decided above this port; the
/// port only asks. Both queries throw <see cref="DnsQueryException"/> when there is no answer at
/// all, or the name is not one a query can ask for, and return the answer — whatever its response
/// code — otherwise.
/// </remarks>
public interface IDnsResolver
{
    /// <summary>Asks the resolvers this host is configured with, recursively. For the stable records: which servers hold a zone, and where they are.</summary>
    Task<DnsAnswer> QueryAsync(string name, DnsRecordType type, CancellationToken cancellationToken);

    /// <summary>Asks one name server, recursion not desired: what it holds itself, never what it cached.</summary>
    Task<DnsAnswer> QueryServerAsync(IPAddress server, string name, DnsRecordType type, CancellationToken cancellationToken);
}
