using System.Net;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// How Validation reads a <see cref="DnsAnswer"/>: which records a name owns, and which name
/// servers and addresses a name has. <see cref="DnsTxtLookup"/> and
/// <see cref="DomainNameServerCheck"/> both read answers this way, so that the domain's own name
/// servers are found as Validation finds a zone's (ADR 0045); each orders what it finds itself.
/// </summary>
internal static class DnsAnswerReading
{
    private static readonly DnsRecordType[] s_addressRecordTypes = [DnsRecordType.A, DnsRecordType.Aaaa];

    /// <summary>The data of the records of one type owned by one name, however the answer spelt the name.</summary>
    /// <param name="answer">The answer to read.</param>
    /// <param name="name">The owner name, spelt as <see cref="Canonical"/> spells it.</param>
    /// <param name="type">The record type.</param>
    public static IEnumerable<string> RecordsAt(DnsAnswer answer, string name, DnsRecordType type) => answer.Records
        .Where(record => record.Type == type && string.Equals(Canonical(record.Name), name, StringComparison.Ordinal))
        .Select(record => record.Value);

    /// <summary>A name as the lookup spells it: lowercase, no trailing dot.</summary>
    /// <param name="name">The name as an answer or the host spelt it.</param>
    public static string Canonical(string name) => name.TrimEnd('.').ToLowerInvariant();

    /// <summary>The names of the name servers an NS answer gives for a name, each once, in the order the answer gave them.</summary>
    /// <param name="answer">The answer to an NS query for the name.</param>
    /// <param name="name">The name asked for, spelt as <see cref="Canonical"/> spells it.</param>
    public static IEnumerable<string> NameServersIn(DnsAnswer answer, string name) =>
        RecordsAt(answer, name, DnsRecordType.Ns).Select(Canonical).Distinct();

    /// <summary>
    /// Every IPv4 and IPv6 address of the hosts, asked of the host's own resolvers host by host, A
    /// before AAAA, in the order they answered and with duplicates left in.
    /// </summary>
    /// <param name="resolver">The resolver to ask.</param>
    /// <param name="hosts">The host names, spelt as <see cref="Canonical"/> spells them.</param>
    /// <param name="cancellationToken">Stops the queries.</param>
    public static async Task<List<IPAddress>> AddressesOfAsync(
        IDnsResolver resolver,
        IReadOnlyList<string> hosts,
        CancellationToken cancellationToken)
    {
        List<IPAddress> addresses = [];

        foreach (string host in hosts)
        {
            foreach (DnsRecordType type in s_addressRecordTypes)
            {
                // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
                DnsAnswer answer = await resolver.QueryAsync(host, type, cancellationToken).ConfigureAwait(false);
                addresses.AddRange(RecordsAt(answer, host, type).Select(IPAddress.Parse));
            }
        }

        return addresses;
    }
}
