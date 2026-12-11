using System.Net;
using System.Net.Sockets;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// Stands in for DNS. The host's resolvers answer every record of the asked type, whichever
/// name owns it; a server answers everything it holds at the asked name, whatever its type.
/// Both are more than a real answer carries, so that the validator is seen to read owner
/// names and types itself.
/// </summary>
internal sealed class StubResolver : IDnsResolver
{
    private readonly List<DnsRecord> _recursive = [];
    private readonly Dictionary<IPAddress, List<DnsRecord>> _servers = [];
    private readonly Dictionary<IPAddress, int> _responseCodes = [];
    private readonly HashSet<IPAddress> _notAuthoritative = [];

    public List<(IPAddress? Server, string Name, DnsRecordType Type)> Queries { get; } = [];

    public IReadOnlyList<IPAddress> ServersAsked => [.. Queries.Where(query => query.Server is not null).Select(query => query.Server!)];

    /// <summary>The names the host's resolvers were asked for an A or an AAAA record, once for each query.</summary>
    public IReadOnlyList<string> AddressQueries =>
        [.. Queries.Where(query => query.Server is null && query.Type is DnsRecordType.A or DnsRecordType.Aaaa).Select(query => query.Name)];

    public Dictionary<IPAddress, Exception> ServerFailures { get; } = [];

    public Exception? RecursiveFailure { get; init; }

    public Action? OnQuery { get; init; }

    /// <summary>A zone held by one name server host, reachable at the given addresses.</summary>
    public StubResolver WithZone(string apex, string host, params IPAddress[] addresses)
    {
        _recursive.Add(new DnsRecord(apex, DnsRecordType.Ns, host));

        foreach (IPAddress address in addresses)
        {
            DnsRecordType type = address.AddressFamily is AddressFamily.InterNetworkV6 ? DnsRecordType.Aaaa : DnsRecordType.A;
            _recursive.Add(new DnsRecord(host, type, address.ToString()));
            _servers.TryAdd(address, []);
        }

        return this;
    }

    /// <summary>
    /// A zone named by <paramref name="count"/> name server hosts, <c>ns1</c> to <c>nsN</c> under
    /// the apex, the host <c>nsI</c> at <c>network.I</c>; each server holds <paramref name="held"/>,
    /// when one is given.
    /// </summary>
    public StubResolver WithNameServers(string apex, string network, int count, DnsRecord? held = null)
    {
        foreach (int host in Enumerable.Range(1, count))
        {
            var address = IPAddress.Parse($"{network}.{host}");
            WithZone(apex, $"ns{host}.{apex}", address);

            if (held is not null)
            {
                WithRecord(address, held);
            }
        }

        return this;
    }

    public StubResolver WithTextRecord(IPAddress server, string name, string value) =>
        WithRecord(server, new DnsRecord(name, DnsRecordType.Txt, value));

    /// <summary>A record a server holds, or one the host's resolvers answer when <paramref name="server"/> is null.</summary>
    public StubResolver WithRecord(IPAddress? server, DnsRecord record)
    {
        if (server is null)
        {
            _recursive.Add(record);
        }
        else
        {
            _servers.TryAdd(server, []);
            _servers[server].Add(record);
        }

        return this;
    }

    public StubResolver WithResponseCode(IPAddress server, int responseCode)
    {
        _responseCodes[server] = responseCode;

        return this;
    }

    /// <summary>A server the name server records point at, which does not hold the zone and answers without authority.</summary>
    public StubResolver WithoutAuthority(IPAddress server)
    {
        _notAuthoritative.Add(server);

        return this;
    }

    public Task<DnsAnswer> QueryAsync(string name, DnsRecordType type, CancellationToken cancellationToken)
    {
        Queries.Add((null, name, type));
        OnQuery?.Invoke();

        if (RecursiveFailure is not null)
        {
            return Task.FromException<DnsAnswer>(RecursiveFailure);
        }

        return Task.FromResult(new DnsAnswer(DnsAnswer.NoError, false, [.. _recursive.Where(record => record.Type == type)]));
    }

    public Task<DnsAnswer> QueryServerAsync(IPAddress server, string name, DnsRecordType type, CancellationToken cancellationToken)
    {
        Queries.Add((server, name, type));

        if (ServerFailures.TryGetValue(server, out Exception? failure))
        {
            return Task.FromException<DnsAnswer>(failure);
        }

        List<DnsRecord> held = _servers.TryGetValue(server, out List<DnsRecord>? records) ? records : [];
        int responseCode = _responseCodes.TryGetValue(server, out int code) ? code : DnsAnswer.NoError;

        return Task.FromResult(new DnsAnswer(
            responseCode,
            !_notAuthoritative.Contains(server),
            [.. held.Where(record => string.Equals(record.Name.TrimEnd('.'), name, StringComparison.OrdinalIgnoreCase))]));
    }
}
