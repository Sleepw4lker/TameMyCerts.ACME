using System.Net;
using System.Net.Sockets;
using System.Text;
using DnsClient;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// <c>dns-01</c> at the port: which Identifiers it can prove control of, how it finds the zone's
/// authoritative servers, that only they are asked for the record (ADR 0007), and how it reads
/// what they answer.
/// </summary>
public sealed class Dns01ChallengeValidatorTests
{
    private const string Token = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA";
    private const string KeyAuthorization = Token + ".nDNtTFB6VKzMzOSxRMlAe1Y5A7KCa0Cbqe8XAhcSGV0";

    /// <summary>SHA-256 of the key authorization, base64url (RFC 8555 §8.4), computed outside the code under test.</summary>
    private const string ExpectedRecord = "TE62WnpqR21LPRjrGTvLmWiKyMocKenoifglA-8flAw";

    private const string ChallengeName = "_acme-challenge.www.example.test";
    private const string Zone = "example.test";

    /// <summary>Platform text, naming an address of no Identifier: none of it may reach a Challenge's error.</summary>
    private const string Marker = "Exception from 198.51.100.99";

    private static readonly Identifier s_dnsName = new(IdentifierType.Dns, "www.example.test");
    private static readonly IPAddress s_primary = IPAddress.Parse("192.0.2.53");
    private static readonly IPAddress s_secondary = IPAddress.Parse("192.0.2.54");

    private static ChallengeValidationRequest Request(Identifier identifier) => new(identifier, Token, KeyAuthorization);

    private static Task<ChallengeValidationOutcome> ValidateAsync(StubResolver resolver, Identifier? identifier = null) =>
        Validator(resolver).ValidateAsync(Request(identifier ?? s_dnsName), TestContext.Current.CancellationToken);

    /// <summary>Which name server addresses one attempt asks of a fresh resolver over these addresses.</summary>
    private static async Task<IReadOnlyList<IPAddress>> AskedOnAttemptAsync(int attempt, params IPAddress[] addresses)
    {
        StubResolver resolver = new StubResolver().WithZone(Zone, "ns1.example.test", addresses);

        _ = await Validator(resolver).ValidateAsync(
            Request(s_dnsName) with { Attempt = attempt },
            TestContext.Current.CancellationToken);

        return resolver.ServersAsked;
    }

    /// <summary>Forty IPv4 addresses, in ascending order: what a zone loaded by forty domain controllers lists.</summary>
    private static IPAddress[] FortyAddresses() => [.. Enumerable.Range(1, 40).Select(host => IPAddress.Parse($"192.0.2.{host}"))];

    private static Dns01ChallengeValidator Validator(StubResolver resolver, ValidationOptions? options = null) =>
        new(resolver, ValidationTargets.Policy(options ?? new ValidationOptions()), TimeProvider.System);

    /// <summary>The usual arrangement: one zone on one server.</summary>
    private static StubResolver Resolver() => new StubResolver().WithZone(Zone, "ns1.example.test", s_primary);

    [Theory]
    [InlineData(IdentifierType.Dns, "www.example.test", true)]
    [InlineData(IdentifierType.Dns, "*.example.test", true)]
    [InlineData(IdentifierType.Ip, "192.0.2.10", false)]
    public void Supports_DNS_names_wildcards_included_and_never_an_IP_address(IdentifierType type, string value, bool supported)
    {
        Dns01ChallengeValidator validator = Validator(new StubResolver());

        Assert.Equal(supported, validator.Supports(new Identifier(type, value)));
    }

    [Fact]
    public async Task Finds_the_zone_s_authoritative_servers_and_asks_only_them_for_the_record()
    {
        // The name servers of a zone and their addresses are stable, and are read through the
        // host's own resolvers; the record is fresh, and is read from the servers that hold the
        // zone, never from a cache (ADR 0007).
        StubResolver resolver = Resolver().WithTextRecord(s_primary, ChallengeName, ExpectedRecord);

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver);

        Assert.True(outcome.Succeeded);
        Assert.Equal(
            [
                (null, ChallengeName, DnsRecordType.Ns),
                (null, "www.example.test", DnsRecordType.Ns),
                (null, Zone, DnsRecordType.Ns),
                (null, "ns1.example.test", DnsRecordType.A),
                (null, "ns1.example.test", DnsRecordType.Aaaa),
                (s_primary, ChallengeName, DnsRecordType.Txt),
            ],
            resolver.Queries);
    }

    [Fact]
    public async Task Asks_for_the_record_under_the_base_name_of_a_wildcard()
    {
        StubResolver resolver = Resolver().WithTextRecord(s_primary, "_acme-challenge.example.test", ExpectedRecord);

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver, new Identifier(IdentifierType.Dns, "*.example.test"));

        Assert.True(outcome.Succeeded);
        Assert.Contains((s_primary, "_acme-challenge.example.test", DnsRecordType.Txt), resolver.Queries);
    }

    [Fact]
    public async Task Accepts_a_match_against_any_TXT_record_at_the_name_not_only_the_first()
    {
        // A server owner validating two Orders at once has two records at the name, and a
        // record left behind by a previous Order is common.
        StubResolver resolver = Resolver()
            .WithTextRecord(s_primary, ChallengeName, "a-record-from-an-earlier-order")
            .WithTextRecord(s_primary, ChallengeName, ExpectedRecord);

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver);

        Assert.True(outcome.Succeeded);
    }

    [Fact]
    public async Task Accepts_the_record_from_any_of_the_zone_s_servers_because_replication_lags()
    {
        // With Active Directory-integrated DNS, every domain controller is authoritative and the
        // record reaches them one replication at a time. The first server that holds it is enough.
        StubResolver resolver = new StubResolver()
            .WithZone(Zone, "ns1.example.test", s_primary)
            .WithZone(Zone, "ns2.example.test", s_secondary)
            .WithTextRecord(s_secondary, ChallengeName, ExpectedRecord);

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver);

        Assert.True(outcome.Succeeded);
        Assert.Equal([s_primary, s_secondary], resolver.ServersAsked);
    }

    [Fact]
    public async Task Asks_a_server_s_IPv4_address_before_its_IPv6_address()
    {
        // Most internal networks reach their name servers over IPv4; an unreachable IPv6 address
        // costs a query timeout, so it comes second.
        var six = IPAddress.Parse("2001:db8::53");
        StubResolver resolver = new StubResolver()
            .WithZone(Zone, "ns1.example.test", six, s_primary)
            .WithTextRecord(six, ChallengeName, ExpectedRecord);

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver);

        Assert.True(outcome.Succeeded);
        Assert.Equal([s_primary, six], resolver.ServersAsked);
    }

    [Fact]
    public async Task Follows_a_CNAME_at_the_challenge_name_to_the_target_s_own_authoritative_servers()
    {
        // The target clients document delegating _acme-challenge to a zone the server owner
        // controls. The target's record is read from the target zone's servers, not from whatever
        // the first server appended: a server that also recurses appends what it cached.
        const string target = "_acme-challenge.www.example.test.acme-dns.example";
        StubResolver resolver = Resolver()
            .WithZone("acme-dns.example", "NS1.Acme-DNS.Example.", s_secondary)
            .WithRecord(s_primary, new DnsRecord(ChallengeName + ".", DnsRecordType.Cname, "_ACME-challenge.www.example.test.ACME-dns.example."))
            .WithRecord(s_primary, new DnsRecord(target + ".", DnsRecordType.Txt, "a-stale-cached-value"))
            .WithTextRecord(s_secondary, target, ExpectedRecord);

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver);

        Assert.True(outcome.Succeeded);
        Assert.Equal(
            [(s_primary, ChallengeName, DnsRecordType.Txt), (s_secondary, target, DnsRecordType.Txt)],
            resolver.Queries.Where(query => query.Server is not null));
        Assert.Contains((null, "ns1.acme-dns.example", DnsRecordType.A), resolver.Queries);
    }

    [Fact]
    public async Task Gives_up_on_a_CNAME_chain_longer_than_ten()
    {
        StubResolver resolver = Resolver()
            .WithRecord(s_primary, new DnsRecord(ChallengeName, DnsRecordType.Cname, ChallengeName));

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:dns",
                $"Looking up {ChallengeName} followed more than 10 CNAME records."),
            outcome.Error);
        Assert.Equal(11, resolver.ServersAsked.Count);
    }

    [Fact]
    public async Task Gives_up_on_a_CNAME_loop_between_two_names_at_the_same_cap()
    {
        const string other = "_acme-challenge.other.example.test";
        StubResolver resolver = Resolver()
            .WithRecord(s_primary, new DnsRecord(ChallengeName, DnsRecordType.Cname, other))
            .WithRecord(s_primary, new DnsRecord(other, DnsRecordType.Cname, ChallengeName));

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:dns",
                $"Looking up {ChallengeName} followed more than 10 CNAME records."),
            outcome.Error);
        Assert.Equal(11, resolver.ServersAsked.Count);
    }

    [Theory]
    [InlineData(" " + ExpectedRecord)]
    [InlineData(ExpectedRecord + " ")]
    [InlineData("\t" + ExpectedRecord)]
    [InlineData(ExpectedRecord + "\t")]
    public async Task Compares_the_TXT_value_exactly_without_trimming_whitespace(string published)
    {
        // RFC 8555 §8.4 asks for the digest, and a TXT value carries no line ending a web server
        // might add; standards-conformance.md states the exact comparison.
        StubResolver resolver = Resolver().WithTextRecord(s_primary, ChallengeName, published);

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver);

        Assert.Equal("urn:ietf:params:acme:error:unauthorized", outcome.Error?.Type);
        Assert.StartsWith($"The TXT records at {ChallengeName} on name server 192.0.2.53", outcome.Error?.Detail, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("TE62WnpqR21LPRjrGTvL", "mWiKyMocKenoifglA-8flAw")]
    [InlineData("TE62WnpqR21LPRjrGTvLmWiKyMocKenoifglA-8flAw", "")]
    [InlineData("T", "E62WnpqR21LPRjrGTvLmWiKyMocKenoifglA-8flA", "w")]
    public async Task Accepts_the_digest_split_into_character_strings_as_a_name_server_sends_it(params string[] strings)
    {
        // RFC 8555 §8.4 compares the record's value, and a TXT record's value is its
        // character-strings joined, as the authoritative answer's reader joins them.
        StubResolver resolver = Resolver().WithRecord(s_primary, TextRecordOnTheWire(ChallengeName, strings));

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver);

        Assert.True(outcome.Succeeded);
    }

    [Theory]
    [InlineData(238)]
    [InlineData(253)]
    public async Task Reports_an_Identifier_whose_challenge_name_is_longer_than_255_octets_as_a_DNS_problem(int length)
    {
        // #814: every label fits in 63 octets and the Identifier in 253, but _acme-challenge. ahead
        // of it is a name longer than a DNS query can ask for. The real adapter refuses it before
        // the lookup client sees it, as a failed query rather than an ArgumentException that would
        // end the attempt as serverInternal.
        string name = $"{new string('a', 63)}.{new string('b', 63)}.{new string('c', 63)}.{new string('d', length - 197)}.test";
        Assert.Equal(length, name.Length);
        Dns01ChallengeValidator validator = new(RealResolverAtAnUnusedPort(), ValidationTargets.Policy(), TimeProvider.System);

        ChallengeValidationOutcome outcome = await validator.ValidateAsync(
            Request(new Identifier(IdentifierType.Dns, name)),
            TestContext.Current.CancellationToken);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:dns",
                $"Looking up _acme-challenge.{name} failed: a name it leads to is not one a DNS query can ask for."),
            outcome.Error);
        Assert.Equal(DnsQueryFailure.NotQueryable, Assert.IsType<DnsQueryException>(outcome.Cause).Failure);
    }

    /// <summary>
    /// The real adapter, onto a resolver at a loopback port nothing listens on: a query that got as
    /// far as the network would fail as unreachable, not as a name it cannot ask for.
    /// </summary>
    private static DnsClientResolver RealResolverAtAnUnusedPort()
    {
        TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();

        return new DnsClientResolver(
            new LookupClient(new LookupClientOptions(new NameServer(IPAddress.Loopback, port))
            {
                UseCache = false,
                Retries = 0,
                UseTcpOnly = true,
                Timeout = TimeSpan.FromSeconds(1),
            }),
            port,
            TimeProvider.System);
    }

    /// <summary>A TXT record of these character-strings as an authoritative server's answer carries it, read by the adapter's own reader.</summary>
    private static DnsRecord TextRecordOnTheWire(string owner, string[] strings)
    {
        const ushort id = 0xBEEF;
        List<byte> message = [0xBE, 0xEF, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00];

        foreach (string label in owner.Split('.'))
        {
            message.Add((byte)label.Length);
            message.AddRange(Encoding.ASCII.GetBytes(label));
        }

        byte[] data = [.. strings.SelectMany(text => (byte[])[(byte)text.Length, .. Encoding.ASCII.GetBytes(text)])];
        message.AddRange([0x00, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, (byte)data.Length]);
        message.AddRange(data);

        return Assert.Single(AuthoritativeDnsMessage.Answer([.. message], id).Records);
    }

    [Theory]
    [InlineData(DnsAnswer.NoError)]
    [InlineData(DnsAnswer.NameError)]
    public async Task Reports_no_record_at_the_name_as_unauthorized(int responseCode)
    {
        StubResolver resolver = Resolver().WithResponseCode(s_primary, responseCode);

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:unauthorized",
                $"No TXT record exists at {ChallengeName} on name server 192.0.2.53 for {Zone}."),
            outcome.Error);
    }

    [Fact]
    public async Task Reports_records_that_are_not_the_one_expected_as_unauthorized()
    {
        StubResolver resolver = Resolver().WithTextRecord(s_primary, ChallengeName, Token + ".someone-else");

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:unauthorized",
                $"The TXT records at {ChallengeName} on name server 192.0.2.53 for {Zone} do not include the one expected " +
                "for this Account and Challenge. Check that the record was published by the client holding this Account's key."),
            outcome.Error);
    }

    [Theory]
    [InlineData(2, "SERVFAIL")]
    [InlineData(5, "REFUSED")]
    [InlineData(4, "DNS response code 4")]
    public async Task Reports_a_server_that_would_not_answer_the_query_naming_the_response_code(int responseCode, string described)
    {
        // REFUSED is what a server answers for a zone it does not hold: the name server records
        // point somewhere stale, which the server owner can fix once told.
        StubResolver resolver = Resolver().WithResponseCode(s_primary, responseCode);

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:dns",
                $"Name server 192.0.2.53 for {Zone} answered the query for {ChallengeName} with {described}."),
            outcome.Error);
    }

    [Fact]
    public async Task Ignores_what_a_server_answers_without_authority_because_that_is_a_cache_or_a_referral()
    {
        // The name server records went stale and point at a server that no longer holds the
        // zone. It answers from its cache, or with a referral, which is exactly what ADR 0007
        // rules out; a cached copy of the right record is no proof that the zone holds it.
        StubResolver resolver = new StubResolver()
            .WithZone(Zone, "ns1.example.test", s_primary)
            .WithZone(Zone, "ns2.example.test", s_secondary)
            .WithoutAuthority(s_primary)
            .WithTextRecord(s_primary, ChallengeName, ExpectedRecord);

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:dns",
                $"Name server 192.0.2.53 for {Zone} answered the query for {ChallengeName} without authority for the zone; " +
                "the name server records may be stale."),
            outcome.Error);
        Assert.Equal([s_primary, s_secondary], resolver.ServersAsked);
    }

    [Theory]
    [MemberData(nameof(QueryFailures))]
    public async Task Reports_a_name_server_that_did_not_answer_in_its_own_words(DnsQueryFailure failure, string words)
    {
        // What the platform or the DNS library said goes to the Diagnostic Log only (ADR 0086).
        StubResolver resolver = Resolver();
        DnsQueryException exception = new(failure, Marker, new SocketException((int)SocketError.SocketError, Marker));
        resolver.ServerFailures[s_primary] = exception;

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:dns",
                $"Name server 192.0.2.53 for {Zone} did not answer the query for {ChallengeName}: {words}."),
            outcome.Error);
        Assert.Same(exception, outcome.Cause);
    }

    public static TheoryData<DnsQueryFailure, string> QueryFailures => new()
    {
        { DnsQueryFailure.Unreachable, "the DNS server could not be reached" },
        { DnsQueryFailure.Refused, "the DNS server refused the connection" },
        { DnsQueryFailure.TimedOut, "the DNS server did not answer in time" },
        { DnsQueryFailure.Unreadable, "the DNS server's answer could not be read" },
        { DnsQueryFailure.NotQueryable, "a name it leads to is not one a DNS query can ask for" },
    };

    [Fact]
    public async Task Prefers_what_a_server_answered_over_a_server_that_did_not_answer()
    {
        // One server down is the ordinary case; what the other one holds is the useful message.
        StubResolver resolver = new StubResolver()
            .WithZone(Zone, "ns1.example.test", s_primary)
            .WithZone(Zone, "ns2.example.test", s_secondary);
        resolver.ServerFailures[s_primary] = new DnsQueryException(DnsQueryFailure.Unreachable, "No connection could be established.");

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:unauthorized",
                $"No TXT record exists at {ChallengeName} on name server 192.0.2.54 for {Zone}."),
            outcome.Error);
    }

    [Fact]
    public async Task Reports_the_first_server_s_answer_when_none_of_them_holds_the_record()
    {
        StubResolver resolver = new StubResolver()
            .WithZone(Zone, "ns1.example.test", s_primary)
            .WithZone(Zone, "ns2.example.test", s_secondary);

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver);

        Assert.Equal([s_primary, s_secondary], resolver.ServersAsked);
        Assert.Equal($"No TXT record exists at {ChallengeName} on name server 192.0.2.53 for {Zone}.", outcome.Error!.Detail);
    }

    [Fact]
    public async Task Reports_the_first_server_when_none_of_them_could_be_reached()
    {
        StubResolver resolver = new StubResolver()
            .WithZone(Zone, "ns1.example.test", s_primary)
            .WithZone(Zone, "ns2.example.test", s_secondary);
        resolver.ServerFailures[s_primary] = new DnsQueryException(DnsQueryFailure.Unreachable, "No connection could be established.");
        resolver.ServerFailures[s_secondary] = new DnsQueryException(DnsQueryFailure.Unreachable, "No connection could be established.");

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver);

        Assert.Equal([s_primary, s_secondary], resolver.ServersAsked);
        Assert.Equal("urn:ietf:params:acme:error:dns", outcome.Error!.Type);
        Assert.StartsWith($"Name server 192.0.2.53 for {Zone} did not answer", outcome.Error.Detail);
    }

    [Fact]
    public async Task Asks_no_more_than_sixteen_of_a_zone_s_name_server_addresses_keeping_IPv4_first()
    {
        // Each address is a connection of its own, to servers the Account's zone chose; one host
        // answering at once for a whole IPv6 prefix must not make an attempt open hundreds.
        IPAddress[] sixes = [.. Enumerable.Range(1, 10).Select(host => IPAddress.Parse($"2001:db8::{host}"))];
        IPAddress[] fours = [.. Enumerable.Range(1, 10).Select(host => IPAddress.Parse($"192.0.2.{host}"))];
        StubResolver resolver = new StubResolver().WithZone(Zone, "ns1.example.test", [.. sixes, .. fours]);

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver);

        Assert.Equal([.. fours, .. sixes[..6]], resolver.ServersAsked);
        Assert.Equal($"No TXT record exists at {ChallengeName} on name server 192.0.2.1 for {Zone}.", outcome.Error!.Detail);
    }

    [Fact]
    public async Task Counts_the_addresses_asked_before_a_CNAME_against_the_same_sixteen()
    {
        // The cap is the attempt's, not each zone's: a CNAME chain of ten zones would otherwise
        // multiply it by eleven.
        const string target = "_acme-challenge.www.example.test.acme-dns.example";
        IPAddress[] first = [.. Enumerable.Range(1, 3).Select(host => IPAddress.Parse($"192.0.2.{host}"))];
        IPAddress[] second = [.. Enumerable.Range(1, 20).Select(host => IPAddress.Parse($"198.51.100.{host}"))];
        StubResolver resolver = new StubResolver()
            .WithZone(Zone, "ns1.example.test", first)
            .WithZone("acme-dns.example", "ns1.acme-dns.example", second)
            .WithRecord(first[2], new DnsRecord(ChallengeName, DnsRecordType.Cname, target));
        resolver.ServerFailures[first[0]] = new DnsQueryException(DnsQueryFailure.Unreachable, "No connection could be established.");
        resolver.ServerFailures[first[1]] = new DnsQueryException(DnsQueryFailure.Unreachable, "No connection could be established.");

        _ = await ValidateAsync(resolver);

        Assert.Equal([.. first, .. second[..13]], resolver.ServersAsked);
    }

    [Fact]
    public async Task Asks_a_zone_whose_addresses_just_fit_what_is_left_of_the_sixteen_in_sorted_order_on_any_attempt()
    {
        // Three addresses of the first zone leave thirteen for the CNAME target's zone, which has
        // exactly thirteen: all of them are asked, from the first, and not from an offset of
        // sixteen times the attempt number as a zone too large to ask whole would be.
        const string target = "_acme-challenge.www.example.test.acme-dns.example";
        IPAddress[] first = [.. Enumerable.Range(1, 3).Select(host => IPAddress.Parse($"192.0.2.{host}"))];
        IPAddress[] second = [.. Enumerable.Range(1, 13).Select(host => IPAddress.Parse($"198.51.100.{host}"))];
        StubResolver resolver = new StubResolver()
            .WithZone(Zone, "ns1.example.test", first)
            .WithZone("acme-dns.example", "ns1.acme-dns.example", second)
            .WithRecord(first[2], new DnsRecord(ChallengeName, DnsRecordType.Cname, target));
        resolver.ServerFailures[first[0]] = new DnsQueryException(DnsQueryFailure.Unreachable, "No connection could be established.");
        resolver.ServerFailures[first[1]] = new DnsQueryException(DnsQueryFailure.Unreachable, "No connection could be established.");

        _ = await Validator(resolver).ValidateAsync(Request(s_dnsName) with { Attempt = 1 }, TestContext.Current.CancellationToken);

        Assert.Equal([.. first, .. second], resolver.ServersAsked);
    }

    [Fact]
    public async Task Asks_the_next_sixteen_of_a_large_zone_s_addresses_on_each_attempt_wrapping_round()
    {
        // An Active Directory-integrated zone lists every domain controller that loads it. A record
        // written to the thirtieth must not have to replicate to one of the first sixteen before
        // the retry schedule ends (ADR 0007).
        IPAddress[] addresses = FortyAddresses();

        Assert.Equal(addresses[..16], await AskedOnAttemptAsync(0, addresses));
        Assert.Equal(addresses[16..32], await AskedOnAttemptAsync(1, addresses));
        Assert.Equal([.. addresses[32..], .. addresses[..8]], await AskedOnAttemptAsync(2, addresses));
    }

    [Fact]
    public async Task Asks_the_same_subset_on_the_same_attempt_whatever_order_the_host_s_resolver_gives()
    {
        // A resolver that rotates the records it returns must not choose the subset: the addresses
        // are sorted by value first, so the schedule covers them all in a known order.
        IPAddress[] addresses = FortyAddresses();
        IPAddress[] rotated = [.. addresses[25..], .. addresses[..25]];
        IPAddress[] reversed = [.. addresses.Reverse()];

        IReadOnlyList<IPAddress> asked = await AskedOnAttemptAsync(1, addresses);

        Assert.Equal(asked, await AskedOnAttemptAsync(1, addresses));
        Assert.Equal(asked, await AskedOnAttemptAsync(1, rotated));
        Assert.Equal(asked, await AskedOnAttemptAsync(1, reversed));
    }

    [Fact]
    public async Task Keeps_IPv4_first_within_the_subset_an_attempt_asks()
    {
        // Sorted, the list is ten IPv4 then ten IPv6 addresses; attempt 1 starts at the seventh IPv6
        // address and wraps round to the start of the list.
        IPAddress[] sixes = [.. Enumerable.Range(1, 10).Select(host => IPAddress.Parse($"2001:db8::{host}"))];
        IPAddress[] fours = [.. Enumerable.Range(1, 10).Select(host => IPAddress.Parse($"192.0.2.{host}"))];

        IReadOnlyList<IPAddress> asked = await AskedOnAttemptAsync(1, [.. sixes, .. fours]);

        Assert.Equal([.. fours, .. sixes[6..], .. sixes[..2]], asked);
    }

    [Fact]
    public async Task Asks_an_address_two_name_servers_share_once()
    {
        StubResolver resolver = new StubResolver()
            .WithZone(Zone, "ns1.example.test", s_primary)
            .WithZone(Zone, "ns2.example.test", s_primary);

        _ = await ValidateAsync(resolver);

        Assert.Equal([s_primary], resolver.ServersAsked);
    }

    [Fact]
    public async Task Takes_the_offset_modulo_the_zone_however_many_attempts_there_were()
    {
        // Sixteen times the largest attempt number does not fit an int; it must not overflow.
        IPAddress[] addresses = FortyAddresses();

        // 16 × 2147483647 = 34359738352, which is 32 modulo 40.
        Assert.Equal([.. addresses[32..], .. addresses[..8]], await AskedOnAttemptAsync(int.MaxValue, addresses));
    }

    [Fact]
    public async Task Refuses_a_negative_attempt_number()
    {
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => AskedOnAttemptAsync(-1, s_primary));
    }

    [Fact]
    public async Task Gives_up_when_the_sixteen_are_spent_before_a_CNAME_target_s_name_servers()
    {
        const string target = "_acme-challenge.www.example.test.acme-dns.example";
        IPAddress[] first = [.. Enumerable.Range(1, 16).Select(host => IPAddress.Parse($"192.0.2.{host}"))];
        StubResolver resolver = new StubResolver()
            .WithZone(Zone, "ns1.example.test", first)
            .WithZone("acme-dns.example", "ns1.acme-dns.example", s_secondary)
            .WithRecord(first[15], new DnsRecord(ChallengeName, DnsRecordType.Cname, target))
            .WithTextRecord(s_secondary, target, ExpectedRecord);

        foreach (IPAddress server in first[..15])
        {
            resolver.ServerFailures[server] = new DnsQueryException(DnsQueryFailure.Unreachable, "No connection could be established.");
        }

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver);

        Assert.Equal(first, resolver.ServersAsked);
        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:dns",
                $"Looking up {ChallengeName} asked 16 name server addresses before reaching the name servers for acme-dns.example, " +
                "and asks no more in one attempt."),
            outcome.Error);
    }

    [Fact]
    public async Task Resolves_at_most_sixty_four_of_a_zone_s_name_server_names_the_first_in_name_order()
    {
        // The Account's zone chooses its name server records, and the host's resolvers, on a domain
        // member its domain controllers, would otherwise resolve every one of them (ADR 0007). The
        // same names on every attempt keep the addresses the sixteen rotate over the same.
        StubResolver resolver = new StubResolver().WithNameServers(Zone, "192.0.2", 100);
        string[] firstInNameOrder = [.. Enumerable.Range(1, 100).Select(host => $"ns{host}.{Zone}").Order(StringComparer.Ordinal).Take(64)];

        _ = await ValidateAsync(resolver);

        Assert.Equal(128, resolver.AddressQueries.Count);
        Assert.Equal(firstInNameOrder, resolver.AddressQueries.Distinct());
    }

    [Fact]
    public async Task Resolves_every_name_server_name_of_a_zone_that_fits_its_share_in_the_order_the_answer_gives_them()
    {
        // Sixty-four names fit the zone's share exactly, so none is left out and none is put in
        // name order: ns10 is not looked up before ns2.
        StubResolver resolver = new StubResolver().WithNameServers(Zone, "192.0.2", 64);
        string[] inAnswerOrder = [.. Enumerable.Range(1, 64).Select(host => $"ns{host}.{Zone}")];

        _ = await ValidateAsync(resolver);

        Assert.Equal(inAnswerOrder, resolver.AddressQueries.Distinct());
    }

    [Fact]
    public async Task Counts_the_name_server_names_resolved_across_a_CNAME_chain_against_one_cap_of_128()
    {
        // The cap is the attempt's, not each zone's: a CNAME chain of ten zones would otherwise
        // multiply it by eleven.
        const string second = ChallengeName + ".second.example";
        const string third = second + ".third.example";
        StubResolver resolver = new StubResolver()
            .WithNameServers(Zone, "192.0.2", 100, new DnsRecord(ChallengeName, DnsRecordType.Cname, second))
            .WithNameServers("second.example", "198.51.100", 100, new DnsRecord(second, DnsRecordType.Cname, third))
            .WithNameServers("third.example", "203.0.113", 100);

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:dns",
                $"Looking up {ChallengeName} resolved 128 name server names before reaching the name servers for third.example, " +
                "and resolves no more in one attempt."),
            outcome.Error);
        Assert.Equal(256, resolver.AddressQueries.Count);
        Assert.DoesNotContain(resolver.AddressQueries, name => name.EndsWith(".third.example", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Leaves_a_zone_naming_many_name_servers_room_to_resolve_the_zone_its_CNAME_leads_to()
    {
        // Delegating the challenge name by a CNAME is what the operator documentation recommends
        // for a forest with many domain controllers, so their zone must not spend the whole cap.
        const string target = ChallengeName + ".acme-dns.example";
        StubResolver resolver = new StubResolver()
            .WithNameServers(Zone, "192.0.2", 100, new DnsRecord(ChallengeName, DnsRecordType.Cname, target))
            .WithZone("acme-dns.example", "ns1.acme-dns.example", s_secondary)
            .WithTextRecord(s_secondary, target, ExpectedRecord);

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver);

        Assert.True(outcome.Succeeded);
        Assert.Equal(130, resolver.AddressQueries.Count);
    }

    [Fact]
    public async Task Reports_a_name_under_which_no_zone_can_be_found()
    {
        ChallengeValidationOutcome outcome = await ValidateAsync(new StubResolver());

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:dns",
                $"No name server records exist for {ChallengeName} or any name above it, so no authoritative name server could be asked."),
            outcome.Error);
    }

    [Fact]
    public async Task Reports_name_servers_that_have_no_address()
    {
        StubResolver resolver = new StubResolver()
            .WithRecord(null, new DnsRecord(Zone, DnsRecordType.Ns, "ns1.example.test"))
            .WithRecord(null, new DnsRecord(Zone, DnsRecordType.Ns, "ns2.example.test"));

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:dns",
                $"None of the name servers for {Zone} (ns1.example.test, ns2.example.test) has an address."),
            outcome.Error);
    }

    [Fact]
    public async Task Refuses_to_query_name_servers_at_addresses_it_does_not_validate_against()
    {
        // ADR 0044: a name server's address comes from a chain the Account's own zone delegates,
        // so it is a Validation Target like any other and goes through the same policy.
        StubResolver resolver = new StubResolver().WithZone(Zone, "ns1.example.test", IPAddress.Loopback);

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:dns",
                $"The name servers for {Zone} (ns1.example.test) resolve only to addresses this ACME "
                    + "Server does not query."),
            outcome.Error);
        Assert.DoesNotContain(resolver.Queries, query => query.Server is not null);
    }

    [Theory]
    [InlineData("127.0.0.1", null, null)]
    [InlineData("10.9.0.53", "10.9.0.0/16", null)]
    [InlineData("10.9.0.53", null, "192.0.2.0/24")]
    public async Task Refuses_to_query_the_name_servers_of_a_zone_a_CNAME_leads_to_at_addresses_it_does_not_validate_against(
        string address,
        string? denied,
        string? permitted)
    {
        // ADR 0044: the zone a CNAME leads to is chosen by the same chain as the Identifier's own,
        // so its name servers go through the same policy before anything is sent to them.
        const string target = "_acme-challenge.delegated.test";
        var refused = IPAddress.Parse(address);
        StubResolver resolver = Resolver()
            .WithZone("delegated.test", "ns1.delegated.test", refused)
            .WithRecord(s_primary, new DnsRecord(ChallengeName, DnsRecordType.Cname, target))
            .WithTextRecord(refused, target, ExpectedRecord);
        ValidationOptions options = new()
        {
            DeniedQueryTargets = denied is null ? null : [denied],
            PermittedQueryTargets = permitted is null ? null : [permitted],
        };

        ChallengeValidationOutcome outcome = await Validator(resolver, options)
            .ValidateAsync(Request(s_dnsName), TestContext.Current.CancellationToken);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:dns",
                "The name servers for delegated.test (ns1.delegated.test) resolve only to addresses this ACME "
                    + "Server does not query."),
            outcome.Error);
        Assert.Equal([s_primary], resolver.ServersAsked);
    }

    [Fact]
    public async Task Names_every_name_server_that_resolves_only_to_addresses_it_does_not_query()
    {
        StubResolver resolver = new StubResolver()
            .WithZone(Zone, "ns1.example.test", IPAddress.Loopback)
            .WithZone(Zone, "ns2.example.test", IPAddress.IPv6Loopback);

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:dns",
                $"The name servers for {Zone} (ns1.example.test, ns2.example.test) resolve only to addresses this ACME "
                    + "Server does not query."),
            outcome.Error);
    }

    [Fact]
    public async Task Still_queries_a_name_server_on_a_private_address_which_is_the_ordinary_deployment()
    {
        // An internal PKI's zone is served by domain controllers on RFC 1918 addresses. Refusing
        // those would refuse what this ACME Server is for.
        StubResolver resolver = new StubResolver()
            .WithZone(Zone, "ns1.example.test", IPAddress.Parse("10.1.2.53"))
            .WithTextRecord(IPAddress.Parse("10.1.2.53"), ChallengeName, ExpectedRecord);

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver);

        Assert.True(outcome.Succeeded);
    }

    [Theory]
    [MemberData(nameof(QueryFailures))]
    public async Task Reports_the_host_s_own_resolvers_failing_as_a_DNS_problem_without_naming_them(DnsQueryFailure failure, string words)
    {
        // DnsClient.NET's message for a resolver it cannot reach lists the host's resolvers, which
        // are no business of the Account's (ADR 0086).
        DnsQueryException exception = new(
            failure,
            "No connection could be established to any of the following name servers: 198.51.100.99:53 (Udp: 512).");
        StubResolver resolver = new() { RecursiveFailure = exception };

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver);

        Assert.Equal(
            new ChallengeError("urn:ietf:params:acme:error:dns", $"Looking up {ChallengeName} failed: {words}."),
            outcome.Error);
        Assert.Same(exception, outcome.Cause);
    }

    [Fact]
    public async Task Reports_the_attempt_timeout_as_a_DNS_problem()
    {
        StubResolver resolver = new() { RecursiveFailure = new OperationCanceledException("timed out") };

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver);

        Assert.Equal(
            new ChallengeError("urn:ietf:params:acme:error:dns", $"Looking up {ChallengeName} timed out after 30 seconds."),
            outcome.Error);
    }

    [Fact]
    public async Task Lets_the_caller_s_own_cancellation_through()
    {
        // The engine is being stopped; that is not a failed attempt to record against the zone.
        using CancellationTokenSource cancellation = new();
        StubResolver resolver = new() { OnQuery = cancellation.Cancel, RecursiveFailure = new OperationCanceledException(cancellation.Token) };
        Dns01ChallengeValidator validator = Validator(resolver);

        await Assert.ThrowsAsync<OperationCanceledException>(() => validator.ValidateAsync(Request(s_dnsName), cancellation.Token));
    }
}
