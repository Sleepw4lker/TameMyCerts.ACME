using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using DnsClient;
using DnsClient.Protocol;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// Queries DNS: the host's own resolvers through DnsClient.NET, an authoritative name server over a
/// TCP connection of its own. Which server is asked, and for what, is decided above; this sends the
/// question and translates the answer, and nothing more.
/// </summary>
/// <remarks>
/// An authoritative name server is chosen by the zone of whoever ordered the certificate, so its
/// connection is never kept: DnsClient.NET would pool it for the life of the process, and a zone
/// with many name server addresses could then hold one socket, and one port of this host, per
/// address. The connection is reset rather than closed gracefully once the answer is in, as
/// DnsClient.NET's own are, so that no TIME_WAIT holds the port either.
/// </remarks>
[ExcludeFromCodeCoverage(Justification = "Adapter: contains no logic, and is excluded by ADR 0010.")]
public sealed class DnsClientResolver : IDnsResolver
{
    private readonly ILookupClient _lookupClient;
    private readonly int _serverPort;
    private readonly TimeSpan _queryTimeout;
    private readonly TimeProvider _clock;

    /// <summary>
    /// Asks the host's resolvers through <paramref name="lookupClient"/>, and a server named to
    /// <see cref="QueryServerAsync"/> on port 53, with that query's timeout on <paramref name="clock"/>.
    /// </summary>
    /// <param name="lookupClient">The client onto the host's resolvers, with the policy of <see cref="DnsQueryPolicy"/>.</param>
    /// <param name="clock">The clock a named server's <see cref="DnsQueryPolicy.QueryTimeout"/> runs on.</param>
    public DnsClientResolver(ILookupClient lookupClient, TimeProvider clock)
        : this(lookupClient, NameServer.DefaultPort, clock)
    {
    }

    /// <summary>
    /// The same, asking a named server on <paramref name="serverPort"/>, and giving up on it after
    /// <paramref name="queryTimeout"/> instead of <see cref="DnsQueryPolicy.QueryTimeout"/>. For the
    /// tests only: their loopback responder cannot count on port 53 being free on every host the suite
    /// runs on, and a mutation test that only looks for unbounded work must not fail on a loaded host
    /// (#1559).
    /// </summary>
    internal DnsClientResolver(ILookupClient lookupClient, int serverPort, TimeProvider clock, TimeSpan? queryTimeout = null)
    {
        _lookupClient = lookupClient;
        _serverPort = serverPort;
        _queryTimeout = queryTimeout ?? DnsQueryPolicy.QueryTimeout;
        _clock = clock;
    }

    /// <inheritdoc/>
    public async Task<DnsAnswer> QueryAsync(string name, DnsRecordType type, CancellationToken cancellationToken)
    {
        // DnsClient.NET refuses a name it cannot ask for with an ArgumentException, and the name
        // may be a CNAME target or a name server's name from the Validation Target's zone.
        DnsNameLimits.ThrowIfNotQueryable(name);

        try
        {
            return Translate(await _lookupClient
                .QueryAsync(name, QueryTypeOf(type), cancellationToken: cancellationToken)
                .ConfigureAwait(false));
        }
        catch (Exception exception) when (DnsQueryFailures.Of(exception) is { } failure)
        {
            // DnsClient.NET's message for a resolver it could not reach lists the host's resolvers,
            // so only the classification is passed on to the Challenge (ADR 0086).
            throw failure;
        }
    }

    /// <inheritdoc/>
    public async Task<DnsAnswer> QueryServerAsync(IPAddress server, string name, DnsRecordType type, CancellationToken cancellationToken)
    {
        // A cryptographic ID, though over TCP it protects nothing a sequence number does not (ADR 0007).
        ushort id = (ushort)RandomNumberGenerator.GetInt32(ushort.MaxValue + 1);
        byte[] query = AuthoritativeDnsMessage.Query(id, name, (ushort)QueryTypeOf(type));

        using CancellationTokenSource limit = new(_queryTimeout, _clock);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, limit.Token);
        // Disposing the client closes the connection gracefully, on purpose: RFC 7766 §6.2.3 and
        // §6.2.4 leave the close to the DNS client, so TIME_WAIT lands here, not on the name server.
        using TcpClient client = new(server.AddressFamily) { NoDelay = true };

        try
        {
            await client.ConnectAsync(server, _serverPort, timeout.Token).ConfigureAwait(false);
            NetworkStream stream = client.GetStream();
            await stream.WriteAsync(query, timeout.Token).ConfigureAwait(false);

            byte[] length = new byte[2];
            await stream.ReadExactlyAsync(length, timeout.Token).ConfigureAwait(false);
            byte[] answer = new byte[BinaryPrimitives.ReadUInt16BigEndian(length)];
            await stream.ReadExactlyAsync(answer, timeout.Token).ConfigureAwait(false);

            return AuthoritativeDnsMessage.Answer(answer, id);
        }
        catch (Exception exception) when (DnsQueryFailures.Of(exception, _queryTimeout, cancellationToken) is { } failure)
        {
            // How the query failed is sorted above this adapter.
            throw failure;
        }
    }

    private static QueryType QueryTypeOf(DnsRecordType type) => type switch
    {
        DnsRecordType.A => QueryType.A,
        DnsRecordType.Aaaa => QueryType.AAAA,
        DnsRecordType.Cname => QueryType.CNAME,
        DnsRecordType.Ns => QueryType.NS,
        DnsRecordType.Txt => QueryType.TXT,
        _ => throw new ArgumentOutOfRangeException(nameof(type), type, "Not a record type Validation asks for."),
    };

    private static DnsAnswer Translate(IDnsQueryResponse response) => new(
        (int)response.Header.ResponseCode,
        response.Header.HasAuthorityAnswer,
        [.. response.Answers.Select(Translate).OfType<DnsRecord>()]);

    /// <summary>Records of a type Validation does not read, a SOA or a signature, are not carried over.</summary>
    private static DnsRecord? Translate(DnsResourceRecord record) => record switch
    {
        ARecord a => new DnsRecord(a.DomainName.Value, DnsRecordType.A, a.Address.ToString()),
        AaaaRecord aaaa => new DnsRecord(aaaa.DomainName.Value, DnsRecordType.Aaaa, aaaa.Address.ToString()),
        CNameRecord cname => new DnsRecord(cname.DomainName.Value, DnsRecordType.Cname, cname.CanonicalName.Value),
        NsRecord ns => new DnsRecord(ns.DomainName.Value, DnsRecordType.Ns, ns.NSDName.Value),
        TxtRecord txt => new DnsRecord(txt.DomainName.Value, DnsRecordType.Txt, string.Concat(txt.Text)),
        _ => null,
    };
}
