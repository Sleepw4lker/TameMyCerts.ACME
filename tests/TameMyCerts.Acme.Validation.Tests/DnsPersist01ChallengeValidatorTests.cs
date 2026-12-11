using System.Net;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Ports;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// <c>dns-persist-01</c> at the port (draft-ietf-acme-dns-persist-03): where it looks, which
/// records count, and how long the proof lasts. The hashes in the records are computed here,
/// independently of the code under test.
/// </summary>
public sealed class DnsPersist01ChallengeValidatorTests
{
    private const string AccountId = "acct1";
    private const string AccountUrl = "https://acme.contoso.test/acme/account/acct1";
    private const string Prefix = "https://acme.contoso.test/acme/account-hash/";
    private const string Current = "tVgqhKPdpEZ1fzJ9XqXlYwQ6MaE1JvYb8bXq0m3zQxE";
    private const string Earlier = "u7mR5nSgiY0wCk2pLdA4VhB9eTfXoJrZ1sNq8cW3yHk";
    private const string Domain = "www.example.test";
    private const string RecordName = "_validation-persist.www.example.test";
    private const string Issuer = "acme.contoso.test";
    private const string Zone = "example.test";

    private static readonly DateTime s_now = new(2026, 10, 19, 12, 0, 0, DateTimeKind.Utc);
    private static readonly IPAddress s_primary = IPAddress.Parse("192.0.2.53");
    private static readonly IPAddress s_secondary = IPAddress.Parse("192.0.2.54");
    private static readonly Identifier s_name = new(IdentifierType.Dns, Domain);
    private static readonly Identifier s_wildcard = new(IdentifierType.Dns, "*.www.example.test");

    private static long Unix(DateTime moment) => new DateTimeOffset(moment, TimeSpan.Zero).ToUnixTimeSeconds();

    /// <summary>The value of <c>accounturi</c>, built from the draft's text: the length octet, the name, the key and the Account URL, SHA-256, unpadded base64url.</summary>
    private static string Hashed(string name, string thumbprint, string accountUrl = AccountUrl)
    {
        byte[] data = [(byte)name.Length, .. Encoding.ASCII.GetBytes(name), .. Encoding.ASCII.GetBytes(thumbprint), .. Encoding.ASCII.GetBytes(accountUrl)];

        return Prefix + "sha-256/" + Convert.ToBase64String(SHA256.HashData(data)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    private static string Record(string accountUri, string issuer = Issuer, string? extra = null) =>
        $"{issuer}; accounturi={accountUri}" + (extra is null ? string.Empty : "; " + extra);

    private static StubResolver Resolver() => new StubResolver().WithZone(Zone, "ns1.example.test", s_primary);

    private static DnsPersist01ChallengeValidator Validator(
        StubResolver resolver,
        string[]? thumbprints = null,
        ValidationOptions? options = null,
        string baseUrl = "https://acme.contoso.test/",
        DateTime? now = null)
    {
        ValidationOptions settings = options ?? new ValidationOptions();
        StubServerUrls urls = new(baseUrl);
        OfferedChallengeTypes offered = ChallengeOffers.Of(settings, "dns-01", "dns-persist-01");

        return new DnsPersist01ChallengeValidator(
            resolver,
            ValidationTargets.Policy(settings),
            new StubKeyHistory(AccountId, thumbprints ?? [Current]),
            new DnsPersistIssuers(new StaticOptionsMonitor(settings), urls, offered),
            urls,
            new FakeTimeProvider(new DateTimeOffset(now ?? s_now)));
    }

    private static Task<ChallengeValidationOutcome> ValidateAsync(
        StubResolver resolver,
        Identifier? identifier = null,
        string[]? thumbprints = null,
        ValidationOptions? options = null,
        DateTime? now = null) =>
        Validator(resolver, thumbprints, options, now: now).ValidateAsync(
            new ChallengeValidationRequest(identifier ?? s_name, "unused", "unused", AccountId),
            TestContext.Current.CancellationToken);

    [Theory]
    [InlineData(IdentifierType.Dns, "www.example.test", true)]
    [InlineData(IdentifierType.Dns, "*.example.test", true)]
    [InlineData(IdentifierType.Ip, "192.0.2.10", false)]
    public void Supports_DNS_names_wildcards_included_and_never_an_IP_address(IdentifierType type, string value, bool supported)
    {
        Assert.Equal(supported, Validator(new StubResolver()).Supports(new Identifier(type, value)));
        Assert.Equal("dns-persist-01", Validator(new StubResolver()).Type);
    }

    [Theory]
    [InlineData("", 233, true)]
    [InlineData("", 234, false)]
    [InlineData("*.", 233, true)]
    [InlineData("*.", 234, false)]
    public void Supports_only_a_name_whose_record_name_fits_in_253_octets(string wildcard, int length, bool supported)
    {
        // Draft -03 section 6.2 item 2: if _validation-persist.<A> would exceed the 253-octet
        // limit, "The CA MUST NOT query that overlong name or any shortened form of it." The label
        // and its dot take 20 octets, so a name of more than 233 is not offered the challenge.
        string name = string.Join('.', Enumerable.Repeat(new string('a', 63), 3)) + "." + new string('b', length - 197) + ".test";

        Assert.Equal(length, name.Length);
        Assert.Equal(supported, Validator(new StubResolver()).Supports(new Identifier(IdentifierType.Dns, wildcard + name)));
    }

    [Fact]
    public async Task Reads_the_record_under_the_validation_persist_label_through_the_dns_01_query_path()
    {
        StubResolver resolver = Resolver().WithTextRecord(s_primary, RecordName, Record(Hashed(Domain, Current)));

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver);

        Assert.True(outcome.Succeeded);
        Assert.Null(outcome.ValidUntilUtc);
        Assert.Equal(
            [
                (null, RecordName, DnsRecordType.Ns),
                (null, Domain, DnsRecordType.Ns),
                (null, Zone, DnsRecordType.Ns),
                (null, "ns1.example.test", DnsRecordType.A),
                (null, "ns1.example.test", DnsRecordType.Aaaa),
                (s_primary, RecordName, DnsRecordType.Txt),
            ],
            resolver.Queries);
    }

    [Fact]
    public async Task Asks_the_next_sixteen_of_a_large_zone_s_addresses_on_a_later_attempt_as_dns_01_does()
    {
        // ADR 0007: the rotation is the shared query path's, and the attempt number reaches it here too.
        IPAddress[] addresses = [.. Enumerable.Range(1, 40).Select(host => IPAddress.Parse($"192.0.2.{host}"))];
        StubResolver resolver = new StubResolver().WithZone(Zone, "ns1.example.test", addresses);

        _ = await Validator(resolver).ValidateAsync(
            new ChallengeValidationRequest(s_name, "unused", "unused", AccountId, Attempt: 1),
            TestContext.Current.CancellationToken);

        Assert.Equal(addresses[16..32], resolver.ServersAsked);
    }

    [Fact]
    public async Task Resolves_at_most_sixty_four_of_a_zone_s_name_server_names_as_dns_01_does()
    {
        // ADR 0007: the cap on the names the host's resolvers look up is the shared query path's.
        StubResolver resolver = new StubResolver().WithNameServers(Zone, "192.0.2", 100);

        _ = await ValidateAsync(resolver);

        Assert.Equal(128, resolver.AddressQueries.Count);
        Assert.Equal(64, resolver.AddressQueries.Distinct().Count());
    }

    [Fact]
    public async Task Asks_for_the_base_name_of_a_wildcard_and_for_no_name_above_it()
    {
        StubResolver resolver = Resolver().WithTextRecord(s_primary, RecordName, Record(Hashed(Domain, Current), extra: "policy=wildcard"));

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver, s_wildcard);

        Assert.True(outcome.Succeeded);
        Assert.Equal([RecordName], resolver.Queries.Where(query => query.Type is DnsRecordType.Txt).Select(query => query.Name));
    }

    [Fact]
    public async Task Does_not_climb_to_a_record_at_a_parent_name()
    {
        // The draft's statement that policy=wildcard covers subdomains is not acted on.
        StubResolver resolver = Resolver().WithTextRecord(
            s_primary,
            "_validation-persist.example.test",
            Record(Hashed("example.test", Current), extra: "policy=wildcard"));

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver);

        Assert.False(outcome.Succeeded);
        Assert.Equal("urn:ietf:params:acme:error:unauthorized", outcome.Error.Type);
        Assert.Equal(
            $"No TXT record exists at {RecordName} on name server {s_primary} for {Zone}.",
            outcome.Error.Detail);
    }

    [Fact]
    public async Task Accepts_a_record_bound_to_the_domain_omitted_form()
    {
        StubResolver resolver = Resolver().WithTextRecord(s_primary, RecordName, Record(Hashed("*", Current)));

        Assert.True((await ValidateAsync(resolver)).Succeeded);
    }

    [Fact]
    public async Task Accepts_a_record_bound_to_a_key_from_before_a_rollover()
    {
        // The record was published when the Account had the earlier key; the Account has rolled
        // over since, and the record still authorizes it (§4.2).
        StubResolver resolver = Resolver().WithTextRecord(s_primary, RecordName, Record(Hashed(Domain, Earlier)));

        Assert.True((await ValidateAsync(resolver, thumbprints: [Earlier, Current])).Succeeded);
    }

    [Fact]
    public async Task Does_not_accept_a_record_bound_to_a_key_the_Account_never_used()
    {
        StubResolver resolver = Resolver().WithTextRecord(s_primary, RecordName, Record(Hashed(Domain, Earlier)));

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver);

        Assert.False(outcome.Succeeded);
        Assert.Equal("urn:ietf:params:acme:error:unauthorized", outcome.Error.Type);
        Assert.StartsWith($"None of the TXT records at {RecordName} on name server {s_primary} for {Zone} names this ACME Server (acme.contoso.test)", outcome.Error.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Does_not_accept_a_record_bound_to_another_Account_or_another_name()
    {
        StubResolver resolver = Resolver()
            .WithTextRecord(s_primary, RecordName, Record(Hashed(Domain, Current, "https://acme.contoso.test/acme/account/other")))
            .WithTextRecord(s_primary, RecordName, Record(Hashed("mail.example.test", Current)));

        Assert.False((await ValidateAsync(resolver)).Succeeded);
    }

    [Fact]
    public async Task Compares_the_account_URI_exactly_not_without_regard_to_case()
    {
        StubResolver resolver = Resolver().WithTextRecord(s_primary, RecordName, Record(Hashed(Domain, Current).ToUpperInvariant()));

        Assert.False((await ValidateAsync(resolver)).Succeeded);
    }

    [Fact]
    public async Task Skips_a_record_for_another_issuer_and_accepts_one_that_counts_beside_it()
    {
        StubResolver resolver = Resolver()
            .WithTextRecord(s_primary, RecordName, Record(Hashed(Domain, Current), "authority.example"))
            .WithTextRecord(s_primary, RecordName, "v=spf1 -all")
            .WithTextRecord(s_primary, RecordName, Record(Hashed(Domain, Current)));

        Assert.True((await ValidateAsync(resolver)).Succeeded);
    }

    [Fact]
    public async Task Does_not_accept_a_record_that_only_another_issuer_names()
    {
        StubResolver resolver = Resolver().WithTextRecord(s_primary, RecordName, Record(Hashed(Domain, Current), "authority.example"));

        Assert.False((await ValidateAsync(resolver)).Succeeded);
    }

    [Fact]
    public async Task Ignores_parameters_it_does_not_know()
    {
        StubResolver resolver = Resolver().WithTextRecord(s_primary, RecordName, Record(Hashed(Domain, Current), extra: "future=1"));

        Assert.True((await ValidateAsync(resolver)).Succeeded);
    }

    [Fact]
    public async Task Fails_as_malformed_for_a_record_that_names_this_issuer_and_cannot_be_read()
    {
        StubResolver resolver = Resolver().WithTextRecord(s_primary, RecordName, $"{Issuer}; policy=wildcard");

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver);

        Assert.False(outcome.Succeeded);
        Assert.Equal("urn:ietf:params:acme:error:malformed", outcome.Error.Type);
        Assert.Equal(
            $"A TXT record at {RecordName} on name server {s_primary} for {Zone} names this ACME Server as its issuer but cannot be read: The parameter 'accounturi' is missing.",
            outcome.Error.Detail);
    }

    [Fact]
    public async Task One_record_that_counts_is_enough_beside_a_malformed_one()
    {
        StubResolver resolver = Resolver()
            .WithTextRecord(s_primary, RecordName, $"{Issuer}; garbage")
            .WithTextRecord(s_primary, RecordName, Record(Hashed(Domain, Current)));

        Assert.True((await ValidateAsync(resolver)).Succeeded);
    }

    [Fact]
    public async Task Ends_the_proof_at_the_persistUntil_of_the_record()
    {
        DateTime until = s_now.AddDays(30);
        StubResolver resolver = Resolver().WithTextRecord(s_primary, RecordName, Record(Hashed(Domain, Current), extra: $"persistUntil={Unix(until)}"));

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver);

        Assert.True(outcome.Succeeded);
        Assert.Equal(until, outcome.ValidUntilUtc);
    }

    [Fact]
    public async Task Accepts_a_record_up_to_the_end_of_its_persistUntil_second()
    {
        // Draft -03 section 4.1 item 5: "The record is valid for a validation attempt performed at
        // or before its persistUntil timestamp". The timestamp counts whole seconds, so an attempt
        // at any moment of that second is at it. This test used to pin persistUntil == now as
        // passed, which was one second short under -02 as well.
        StubResolver resolver = Resolver().WithTextRecord(s_primary, RecordName, Record(Hashed(Domain, Current), extra: $"persistUntil={Unix(s_now)}"));

        ChallengeValidationOutcome atTheSecond = await ValidateAsync(resolver);
        ChallengeValidationOutcome endOfTheSecond = await ValidateAsync(resolver, now: s_now.AddMilliseconds(999));

        Assert.True(atTheSecond.Succeeded);
        Assert.Equal(s_now, atTheSecond.ValidUntilUtc);
        Assert.True(endOfTheSecond.Succeeded);
    }

    [Fact]
    public async Task Fails_as_persistExpired_for_a_record_that_counts_but_for_its_passed_persistUntil()
    {
        StubResolver resolver = Resolver().WithTextRecord(s_primary, RecordName, Record(Hashed(Domain, Current), extra: $"persistUntil={Unix(s_now.AddSeconds(-1))}"));

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver);

        Assert.False(outcome.Succeeded);
        Assert.Equal("urn:ietf:params:acme:error:persistExpired", outcome.Error.Type);
        Assert.Equal(
            $"The TXT record at {RecordName} on name server {s_primary} for {Zone} that binds this name to this Account has passed its persistUntil.",
            outcome.Error.Detail);
    }

    [Fact]
    public async Task Reports_persistExpired_ahead_of_a_malformed_record_beside_it()
    {
        // Draft -03 section 12.3.1: when records fail for different reasons, the CA reports
        // "persistExpired when eligible".
        StubResolver resolver = Resolver()
            .WithTextRecord(s_primary, RecordName, $"{Issuer}; garbage")
            .WithTextRecord(s_primary, RecordName, Record(Hashed(Domain, Current), extra: $"persistUntil={Unix(s_now.AddDays(-1))}"));

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver);

        Assert.False(outcome.Succeeded);
        Assert.Equal("urn:ietf:params:acme:error:persistExpired", outcome.Error.Type);
    }

    [Fact]
    public async Task Does_not_report_persistExpired_for_an_expired_record_that_lacks_the_policy_a_wildcard_needs()
    {
        // Draft -03 section 12.3.1: a record is otherwise qualifying only if "it satisfies any
        // applicable policy=wildcard requirement", and persistExpired is reported for no other.
        StubResolver resolver = Resolver().WithTextRecord(s_primary, RecordName, Record(Hashed(Domain, Current), extra: $"persistUntil={Unix(s_now.AddDays(-1))}"));

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver, s_wildcard);

        Assert.False(outcome.Succeeded);
        Assert.Equal("urn:ietf:params:acme:error:unauthorized", outcome.Error.Type);
        Assert.Equal(
            $"The TXT record at {RecordName} on name server {s_primary} for {Zone} that binds this name to this Account does not carry policy=wildcard, which a wildcard Identifier needs.",
            outcome.Error.Detail);
    }

    [Fact]
    public async Task Reports_persistExpired_for_a_wildcard_Identifier_when_the_expired_record_carries_policy_wildcard()
    {
        StubResolver resolver = Resolver().WithTextRecord(
            s_primary,
            RecordName,
            Record(Hashed(Domain, Current), extra: $"policy=wildcard; persistUntil={Unix(s_now.AddDays(-1))}"));

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver, s_wildcard);

        Assert.False(outcome.Succeeded);
        Assert.Equal("urn:ietf:params:acme:error:persistExpired", outcome.Error.Type);
    }

    [Fact]
    public async Task Does_not_report_persistExpired_for_an_expired_record_of_another_Account_or_issuer()
    {
        // Draft -03 section 12.3.1: the restriction "ensures that persistExpired never discloses
        // the expiration state of a record belonging to a different account or CA."
        StubResolver resolver = Resolver()
            .WithTextRecord(s_primary, RecordName, Record(Hashed(Domain, Current, AccountUrl + "x"), extra: $"persistUntil={Unix(s_now.AddDays(-1))}"))
            .WithTextRecord(s_primary, RecordName, Record(Hashed(Domain, Current), "other.example", $"persistUntil={Unix(s_now.AddDays(-1))}"));

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver);

        Assert.False(outcome.Succeeded);
        Assert.Equal("urn:ietf:params:acme:error:unauthorized", outcome.Error.Type);
        Assert.StartsWith($"None of the TXT records at {RecordName}", outcome.Error.Detail);
    }

    [Fact]
    public async Task Takes_the_record_that_lasts_longest_and_one_without_an_end_over_any_with()
    {
        DateTime sooner = s_now.AddDays(10);
        DateTime later = s_now.AddDays(20);
        StubResolver both = Resolver()
            .WithTextRecord(s_primary, RecordName, Record(Hashed(Domain, Current), extra: $"persistUntil={Unix(sooner)}"))
            .WithTextRecord(s_primary, RecordName, Record(Hashed("*", Current), extra: $"persistUntil={Unix(later)}"))
            .WithTextRecord(s_primary, RecordName, Record(Hashed(Domain, Current), extra: $"persistUntil={Unix(s_now.AddDays(-1))}"));
        StubResolver unlimited = Resolver()
            .WithTextRecord(s_primary, RecordName, Record(Hashed(Domain, Current), extra: $"persistUntil={Unix(sooner)}"))
            .WithTextRecord(s_primary, RecordName, Record(Hashed("*", Current)));

        Assert.Equal(later, (await ValidateAsync(both)).ValidUntilUtc);
        Assert.Null((await ValidateAsync(unlimited)).ValidUntilUtc);
    }

    [Fact]
    public async Task Needs_policy_wildcard_for_a_wildcard_Identifier()
    {
        StubResolver resolver = Resolver().WithTextRecord(s_primary, RecordName, Record(Hashed(Domain, Current)));

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver, s_wildcard);

        Assert.False(outcome.Succeeded);
        Assert.Equal("urn:ietf:params:acme:error:unauthorized", outcome.Error.Type);
        Assert.Equal(
            $"The TXT record at {RecordName} on name server {s_primary} for {Zone} that binds this name to this Account does not carry policy=wildcard, which a wildcard Identifier needs.",
            outcome.Error.Detail);
    }

    [Fact]
    public async Task Accepts_policy_wildcard_without_regard_to_case()
    {
        StubResolver resolver = Resolver().WithTextRecord(s_primary, RecordName, Record(Hashed(Domain, Current), extra: "policy=WILDCARD"));

        Assert.True((await ValidateAsync(resolver, s_wildcard)).Succeeded);
    }

    [Fact]
    public async Task Does_not_need_a_policy_for_a_name_that_is_not_a_wildcard()
    {
        StubResolver resolver = Resolver().WithTextRecord(s_primary, RecordName, Record(Hashed(Domain, Current), extra: "policy=wildcard"));

        Assert.True((await ValidateAsync(resolver)).Succeeded);
    }

    [Fact]
    public async Task Follows_a_CNAME_at_the_record_name_to_the_zone_that_holds_the_record()
    {
        // The usual delegation: the record lives in a zone the DNS administrator for the
        // application controls, as for _acme-challenge.
        StubResolver resolver = Resolver()
            .WithZone("delegated.test", "ns1.delegated.test", s_secondary)
            .WithRecord(s_primary, new DnsRecord(RecordName, DnsRecordType.Cname, "persist.delegated.test"))
            .WithTextRecord(s_secondary, "persist.delegated.test", Record(Hashed(Domain, Current)));

        Assert.True((await ValidateAsync(resolver)).Succeeded);
    }

    [Theory]
    [InlineData(RecordName)]
    [InlineData("persist.other.example.test")]
    public async Task Gives_up_on_a_CNAME_loop_after_ten_as_dns_01_does(string other)
    {
        // The shared query path's cap, here for a record name that leads to itself directly or
        // through a second name and back.
        StubResolver resolver = Resolver()
            .WithRecord(s_primary, new DnsRecord(RecordName, DnsRecordType.Cname, other))
            .WithRecord(s_primary, new DnsRecord(other, DnsRecordType.Cname, RecordName));

        ChallengeValidationOutcome outcome = await ValidateAsync(resolver);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:dns",
                $"Looking up {RecordName} followed more than 10 CNAME records."),
            outcome.Error);
        Assert.Equal(11, resolver.ServersAsked.Count);
    }

    [Fact]
    public async Task Names_the_advertised_issuers_from_the_setting_when_it_is_set()
    {
        StubResolver resolver = Resolver().WithTextRecord(s_primary, RecordName, Record(Hashed(Domain, Current), "pki.contoso.test"));

        Assert.True((await ValidateAsync(resolver, options: new ValidationOptions { DnsPersistIssuerDomainNames = ["ca.contoso.test", "pki.contoso.test"] })).Succeeded);
        Assert.False((await ValidateAsync(resolver)).Succeeded);
    }

    [Fact]
    public async Task Names_every_advertised_issuer_and_what_to_check_when_no_record_counts()
    {
        StubResolver resolver = Resolver().WithTextRecord(s_primary, RecordName, Record(Hashed(Domain, Earlier), "pki.contoso.test"));

        ChallengeValidationOutcome outcome = await ValidateAsync(
            resolver,
            options: new ValidationOptions { DnsPersistIssuerDomainNames = ["ca.contoso.test", "pki.contoso.test"] });

        Assert.False(outcome.Succeeded);
        Assert.Equal(
            $"None of the TXT records at {RecordName} on name server {s_primary} for {Zone} names this ACME Server "
            + "(ca.contoso.test, pki.contoso.test) as its issuer and binds this name to this Account. Check the issuer "
            + "domain name and the accounturi against the values the directory and the Account give.",
            outcome.Error.Detail);
    }

    private sealed class StubKeyHistory(string accountId, string[] thumbprints) : IAccountKeyHistory
    {
        public Task<IReadOnlyList<string>> DistinctThumbprintsAsync(string id, CancellationToken cancellationToken)
        {
            Assert.Equal(accountId, id);

            return Task.FromResult<IReadOnlyList<string>>(thumbprints);
        }
    }
}
