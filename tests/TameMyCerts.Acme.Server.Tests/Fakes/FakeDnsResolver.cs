using System.Net;
using System.Net.Sockets;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Server.Tests.Fakes;

/// <summary>
/// Stands in for DNS: the resolvers the host is configured with, which answer where zones and
/// their servers are, and the authoritative servers themselves, which answer what a test
/// published on them. Remembers every query, so that a test can assert the record was read from
/// an authoritative server and never through the host's resolvers (ADR 0007).
/// </summary>
public sealed class FakeDnsResolver : IDnsResolver
{
    private readonly List<DnsRecord> _recursive = [];
    private readonly Dictionary<IPAddress, List<DnsRecord>> _servers = [];
    private readonly List<DnsQuery> _queries = [];
    private readonly List<string> _failures = [];

    public IReadOnlyList<DnsQuery> Queries
    {
        get
        {
            lock (_queries)
            {
                return [.. _queries];
            }
        }
    }

    /// <summary>The text of every exception a query has thrown: what no client may read (ADR 0086).</summary>
    public IReadOnlyList<string> TextsNotToDisclose
    {
        get
        {
            lock (_failures)
            {
                return [.. _failures];
            }
        }
    }

    /// <summary>What every query to the host's resolvers throws, as resolvers that do not answer do; null while they answer.</summary>
    public DnsQueryException? ResolverFailure { get; set; }

    /// <summary>
    /// What every query to the host's resolvers waits for before it answers, as resolvers that are
    /// slow to answer do; null while they answer at once.
    /// </summary>
    public Func<Task>? WhileResolving { get; set; }

    /// <summary>The response code the host's resolvers answer with: NOERROR unless a test says otherwise.</summary>
    public int ResolverResponseCode { get; set; } = DnsAnswer.NoError;

    /// <summary>Puts a zone on one authoritative server: the host's resolvers know the zone's name server and its address.</summary>
    public FakeDnsResolver WithZone(string apex, string nameServerHost, IPAddress address)
    {
        DnsRecordType addressType = address.AddressFamily is AddressFamily.InterNetworkV6 ? DnsRecordType.Aaaa : DnsRecordType.A;
        _recursive.Add(new DnsRecord(apex, DnsRecordType.Ns, nameServerHost));
        _recursive.Add(new DnsRecord(nameServerHost, addressType, address.ToString()));
        _servers.TryAdd(address, []);

        return this;
    }

    /// <summary>Publishes one record on an authoritative server, the way a server owner's DNS change does.</summary>
    public void Publish(IPAddress server, DnsRecord record)
    {
        _servers.TryAdd(server, []);
        _servers[server].Add(record);
    }

    public async Task<DnsAnswer> QueryAsync(string name, DnsRecordType type, CancellationToken cancellationToken)
    {
        Remember(new DnsQuery(null, name, type));

        if (WhileResolving is Func<Task> resolving)
        {
            await resolving();
        }

        if (ResolverFailure is DnsQueryException failure)
        {
            throw failure;
        }

        return new DnsAnswer(
            ResolverResponseCode,
            false,
            [.. _recursive.Where(record => record.Type == type && SameName(record.Name, name))]);
    }

    public Task<DnsAnswer> QueryServerAsync(IPAddress server, string name, DnsRecordType type, CancellationToken cancellationToken)
    {
        Remember(new DnsQuery(server, name, type));

        if (!_servers.TryGetValue(server, out List<DnsRecord>? held))
        {
            DnsQueryException failure = new(DnsQueryFailure.Unreachable, $"No connection could be established to {server}.");

            lock (_failures)
            {
                _failures.Add(failure.Message);
            }

            return Task.FromException<DnsAnswer>(failure);
        }

        return Task.FromResult(new DnsAnswer(DnsAnswer.NoError, true, [.. held.Where(record => SameName(record.Name, name))]));
    }

    private static bool SameName(string a, string b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

    private void Remember(DnsQuery query)
    {
        lock (_queries)
        {
            _queries.Add(query);
        }
    }
}

/// <summary>One question asked of DNS: of a specific server, or of the host's resolvers when <see cref="Server"/> is null.</summary>
public sealed record DnsQuery(IPAddress? Server, string Name, DnsRecordType Type);
