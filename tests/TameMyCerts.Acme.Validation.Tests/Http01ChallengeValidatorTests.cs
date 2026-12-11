using System.Net;
using System.Net.Sockets;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// <c>http-01</c> at the port: which Identifiers it can prove control of, which URL it fetches,
/// which addresses it will connect to, where a redirect may lead, and how it reads what comes back.
/// </summary>
public sealed class Http01ChallengeValidatorTests
{
    private const string Token = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA";
    private const string KeyAuthorization = Token + ".nDNtTFB6VKzMzOSxRMlAe1Y5A7KCa0Cbqe8XAhcSGV0";
    private const string WellKnown = "http://www.example.test/.well-known/acme-challenge/" + Token;

    /// <summary>Platform text, naming an address of no Identifier: none of it may reach a Challenge's error.</summary>
    private const string Marker = "Exception from 198.51.100.99";

    private static readonly Identifier s_dnsName = new(IdentifierType.Dns, "www.example.test");

    private static ChallengeValidationRequest Request(Identifier identifier) => new(identifier, Token, KeyAuthorization);

    private static Http01ChallengeValidator Validator(
        StubProbe probe,
        StubAddressResolver? resolver = null,
        ValidationOptions? options = null) =>
        new(probe, resolver ?? new StubAddressResolver(), ValidationTargets.Policy(options ?? new ValidationOptions()), TimeProvider.System);

    private static Task<ChallengeValidationOutcome> ValidateAsync(StubProbe probe, StubAddressResolver? resolver = null) =>
        Validator(probe, resolver).ValidateAsync(Request(s_dnsName), TestContext.Current.CancellationToken);

    [Theory]
    [InlineData(IdentifierType.Dns, "www.example.test", true)]
    [InlineData(IdentifierType.Ip, "192.0.2.10", true)]
    [InlineData(IdentifierType.Dns, "*.example.test", false)]
    public void Supports_anything_that_can_be_fetched_which_a_wildcard_cannot(IdentifierType type, string value, bool supported)
    {
        Http01ChallengeValidator validator = Validator(new StubProbe());

        Assert.Equal(supported, validator.Supports(new Identifier(type, value)));
    }

    [Fact]
    public async Task Fetches_the_well_known_path_on_port_80_and_accepts_the_key_authorization_after_trimming()
    {
        StubProbe probe = new() { Default = new OutboundHttpResponse(200, "  " + KeyAuthorization + "\r\n") };

        ChallengeValidationOutcome outcome = await ValidateAsync(probe);

        Assert.True(outcome.Succeeded);
        Uri fetched = Assert.Single(probe.Fetched);
        Assert.Equal(WellKnown, fetched.AbsoluteUri);
        Assert.Equal(80, fetched.Port);
    }

    [Fact]
    public async Task Fetches_only_from_the_addresses_the_name_was_judged_on()
    {
        // The fetch is pinned to what the policy permitted, so the address that was judged is the
        // address that is dialled and the name cannot resolve elsewhere in between.
        StubAddressResolver resolver = new()
        {
            Default = [IPAddress.Loopback, StubAddressResolver.Documentation, IPAddress.Parse("2001:db8::1")],
        };
        StubProbe probe = new() { Default = new OutboundHttpResponse(200, KeyAuthorization) };

        ChallengeValidationOutcome outcome = await ValidateAsync(probe, resolver);

        Assert.True(outcome.Succeeded);
        Assert.Equal(["www.example.test"], resolver.Resolved);
        Assert.Equal(
            [StubAddressResolver.Documentation, IPAddress.Parse("2001:db8::1")],
            Assert.Single(probe.Targets).Addresses);
    }

    [Fact]
    public async Task Brackets_an_IPv6_address_as_a_URL_host()
    {
        StubProbe probe = new() { Default = new OutboundHttpResponse(200, KeyAuthorization) };
        Http01ChallengeValidator validator = Validator(probe);

        await validator.ValidateAsync(Request(new Identifier(IdentifierType.Ip, "2001:db8::1")), TestContext.Current.CancellationToken);

        Assert.Equal("http://[2001:db8::1]/.well-known/acme-challenge/" + Token, Assert.Single(probe.Fetched).AbsoluteUri);
    }

    [Fact]
    public async Task Uses_an_address_Identifier_as_it_is_without_resolving_it()
    {
        // RFC 8738 §4: the DNS resolution step is skipped, and the address used for validation is
        // the value of the Identifier.
        StubAddressResolver resolver = new();
        StubProbe probe = new() { Default = new OutboundHttpResponse(200, KeyAuthorization) };

        await Validator(probe, resolver).ValidateAsync(
            Request(new Identifier(IdentifierType.Ip, "192.0.2.10")),
            TestContext.Current.CancellationToken);

        Assert.Empty(resolver.Resolved);
        Assert.Equal([IPAddress.Parse("192.0.2.10")], Assert.Single(probe.Targets).Addresses);
    }

    [Theory]
    [InlineData(301)]
    [InlineData(302)]
    [InlineData(303)]
    [InlineData(307)]
    [InlineData(308)]
    public async Task Follows_a_redirect_to_HTTPS(int statusCode)
    {
        // A hardened web server redirects everything to HTTPS, with a certificate it may not
        // have yet. Certificate errors are the transport's to ignore; following is decided here.
        const string secure = "https://www.example.test/.well-known/acme-challenge/" + Token;
        StubProbe probe = new();
        probe.Responses[new Uri(WellKnown)] = new OutboundHttpResponse(statusCode, string.Empty, secure);
        probe.Responses[new Uri(secure)] = new OutboundHttpResponse(200, KeyAuthorization);

        ChallengeValidationOutcome outcome = await ValidateAsync(probe);

        Assert.True(outcome.Succeeded);
        Assert.Equal([WellKnown, secure], probe.Fetched.Select(uri => uri.AbsoluteUri));
    }

    [Fact]
    public async Task Follows_a_redirect_to_an_IPv6_address_with_a_zone_longer_than_a_DNS_label_as_the_address_it_is()
    {
        // DNS's limits are for a name that is resolved; an address literal is not, and its zone,
        // which System.Uri keeps in the host it would hand to DNS, is no label of anything.
        string location = $"http://[2001:db8::1%25{new string('a', 70)}]/.well-known/acme-challenge/{Token}";
        StubProbe probe = new() { Default = new OutboundHttpResponse(200, KeyAuthorization) };
        probe.Responses[new Uri(WellKnown)] = new OutboundHttpResponse(302, string.Empty, location);

        ChallengeValidationOutcome outcome = await ValidateAsync(probe);

        Assert.True(outcome.Succeeded);
        Assert.Equal([IPAddress.Parse("2001:db8::1")], probe.Targets[1].Addresses);
    }

    [Fact]
    public async Task Resolves_a_relative_Location_against_the_URL_that_sent_it()
    {
        StubProbe probe = new();
        probe.Responses[new Uri(WellKnown)] = new OutboundHttpResponse(302, string.Empty, "/challenges/" + Token);
        probe.Responses[new Uri("http://www.example.test/challenges/" + Token)] = new OutboundHttpResponse(200, KeyAuthorization);

        ChallengeValidationOutcome outcome = await ValidateAsync(probe);

        Assert.True(outcome.Succeeded);
    }

    [Fact]
    public async Task Judges_the_address_of_every_redirect_hop_as_well_as_the_first()
    {
        const string onward = "http://redirected.example.test/.well-known/acme-challenge/" + Token;
        StubAddressResolver resolver = new();
        resolver.Addresses["redirected.example.test"] = [IPAddress.Parse("198.51.100.7")];
        StubProbe probe = new();
        probe.Responses[new Uri(WellKnown)] = new OutboundHttpResponse(302, string.Empty, onward);
        probe.Responses[new Uri(onward)] = new OutboundHttpResponse(200, KeyAuthorization);

        ChallengeValidationOutcome outcome = await ValidateAsync(probe, resolver);

        Assert.True(outcome.Succeeded);
        Assert.Equal(["www.example.test", "redirected.example.test"], resolver.Resolved);
        Assert.Equal([IPAddress.Parse("198.51.100.7")], probe.Targets[1].Addresses);
    }

    [Theory]
    [InlineData("127.0.0.1", "a loopback address")]
    [InlineData("169.254.0.1", "a link-local address")]
    public async Task Refuses_to_fetch_from_an_address_the_Identifier_resolves_to_naming_the_reason(string address, string reason)
    {
        StubAddressResolver resolver = new() { Default = [IPAddress.Parse(address)] };
        StubProbe probe = new();

        ChallengeValidationOutcome outcome = await ValidateAsync(probe, resolver);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:connection",
                $"www.example.test resolves to {address}, which is {reason}; this ACME Server does not "
                    + "validate against it."),
            outcome.Error);
        Assert.Empty(probe.Fetched);
    }

    [Fact]
    public async Task Fetches_from_a_private_address_because_that_is_what_this_ACME_Server_is_for()
    {
        // An internal PKI certifies hosts on RFC 1918 addresses; there is no setting that refuses
        // them (ADR 0044).
        StubAddressResolver resolver = new() { Default = [IPAddress.Parse("10.1.2.3")] };
        StubProbe probe = new() { Default = new OutboundHttpResponse(200, KeyAuthorization) };

        ChallengeValidationOutcome outcome = await ValidateAsync(probe, resolver);

        Assert.True(outcome.Succeeded);
        Assert.Equal([IPAddress.Parse("10.1.2.3")], Assert.Single(probe.Targets).Addresses);
    }

    [Fact]
    public async Task Says_an_Identifier_naming_an_address_is_one_it_will_not_connect_to()
    {
        // Only reachable when the setting changed after the Order was placed: an Order naming such
        // an address is refused outright.
        StubProbe probe = new();

        ChallengeValidationOutcome outcome = await Validator(probe).ValidateAsync(
            Request(new Identifier(IdentifierType.Ip, "127.0.0.1")),
            TestContext.Current.CancellationToken);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:connection",
                "'127.0.0.1' is a loopback address, which this ACME Server does not validate against."),
            outcome.Error);
    }

    [Fact]
    public async Task Tells_a_client_nothing_about_where_a_redirect_led_when_it_will_not_go_there()
    {
        // ADR 0044: a redirect target is chosen by whoever answered, so a refused hop is reported
        // without naming the address or the host. A Challenge is not a window onto the network.
        StubAddressResolver resolver = new();
        resolver.Addresses["internal.example.test"] = [IPAddress.Loopback];
        StubProbe probe = new();
        probe.Responses[new Uri(WellKnown)] = new OutboundHttpResponse(
            302,
            string.Empty,
            "http://internal.example.test/.well-known/acme-challenge/" + Token);

        ChallengeValidationOutcome outcome = await ValidateAsync(probe, resolver);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:connection",
                $"Fetching {WellKnown} followed a redirect to a host this ACME Server does not validate against."),
            outcome.Error);
        Assert.Single(probe.Fetched);
    }

    [Theory]
    [InlineData("http://2130706433/")]
    [InlineData("http://0x7f.1/")]
    [InlineData("http://017700000001/")]
    [InlineData("http://0177.0.0.1/")]
    [InlineData("http://127.1/")]
    [InlineData("http://good.example.test@127.0.0.1/")]
    [InlineData("https://good.example.test:secret@127.0.0.1:443/")]
    [InlineData("http://[::1]/")]
    [InlineData("http://[::ffff:127.0.0.1]/")]
    [InlineData("http://[::ffff:7f00:1]/")]
    [InlineData("http://[64:ff9b::7f00:1]/")]
    [InlineData("http://169.254.169.254/")]
    [InlineData("http://0xa9fea9fe/")]
    public async Task A_redirect_to_a_refused_address_in_any_spelling_is_never_dialled_and_not_named(string location)
    {
        // The host of a Location is read by System.Uri, which canonicalises every legacy IPv4
        // spelling and drops the userinfo, before it is taken as a literal and judged. No spelling
        // gets past the policy, none is handed to DNS, and the detail says nothing about it.
        StubAddressResolver resolver = new();
        StubProbe probe = new();
        probe.Responses[new Uri(WellKnown)] = new OutboundHttpResponse(302, string.Empty, location + Token);

        ChallengeValidationOutcome outcome = await ValidateAsync(probe, resolver);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:connection",
                $"Fetching {WellKnown} followed a redirect to a host this ACME Server does not validate against."),
            outcome.Error);
        Assert.Equal([new Uri(WellKnown)], probe.Fetched);
        Assert.Equal(["www.example.test"], resolver.Resolved);
    }

    [Theory]
    [InlineData("https://www.example.test:80/", 80)]
    [InlineData("http://www.example.test:443/", 443)]
    public async Task Follows_a_redirect_to_either_scheme_on_either_port_as_Boulder_does(string location, int port)
    {
        // The port check is scheme-agnostic on purpose: the two ports are the ones the server
        // owner already exposes, and TLS spoken to port 80 (or plain HTTP to 443) reaches no
        // service that port 80 or 443 does not already offer.
        Uri onward = new(location + Token);
        StubProbe probe = new();
        probe.Responses[new Uri(WellKnown)] = new OutboundHttpResponse(302, string.Empty, onward.AbsoluteUri);
        probe.Responses[onward] = new OutboundHttpResponse(200, KeyAuthorization);

        ChallengeValidationOutcome outcome = await ValidateAsync(probe);

        Assert.True(outcome.Succeeded);
        Assert.Equal(onward, probe.Fetched[1]);
        Assert.Equal(port, probe.Fetched[1].Port);
    }

    [Theory]
    [InlineData("file:///C:/Windows/win.ini")]
    [InlineData("file://server/share/key.txt")]
    [InlineData("gopher://www.example.test/_x")]
    [InlineData("javascript:alert(1)")]
    [InlineData("data:text/plain,key")]
    [InlineData("ftp://www.example.test/challenge")]
    [InlineData("ws://www.example.test/challenge")]
    [InlineData("https://www.example.test:8443/challenge")]
    public async Task Refuses_a_second_redirect_to_a_scheme_or_port_it_does_not_follow_without_naming_it(string location)
    {
        const string onward = "http://www.example.test/first/" + Token;
        StubProbe probe = new();
        probe.Responses[new Uri(WellKnown)] = new OutboundHttpResponse(301, string.Empty, onward);
        probe.Responses[new Uri(onward)] = new OutboundHttpResponse(302, string.Empty, location);

        ChallengeValidationOutcome outcome = await ValidateAsync(probe);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:incorrectResponse",
                $"Fetching {WellKnown} followed a redirect to a URL that is not http or https on port 80 or 443."),
            outcome.Error);
        Assert.Equal([new Uri(WellKnown), new Uri(onward)], probe.Fetched);
    }

    [Theory]
    [InlineData("2001:db8::10")]
    [InlineData("::ffff:198.51.100.7")]
    [InlineData("198.51.100.7")]
    public async Task Refuses_to_fetch_from_an_address_of_its_own_host(string address)
    {
        // ADR 0044: whatever the ACME Server's own interfaces carry leads back to its own services.
        StubProbe probe = new();
        Http01ChallengeValidator validator = new(
            probe,
            new StubAddressResolver { Default = [IPAddress.Parse(address)] },
            ValidationTargets.Policy(new ValidationOptions(), "198.51.100.7", "2001:db8::10"),
            TimeProvider.System);

        ChallengeValidationOutcome outcome = await validator.ValidateAsync(
            Request(s_dnsName), TestContext.Current.CancellationToken);

        Assert.Equal("urn:ietf:params:acme:error:connection", outcome.Error?.Type);
        Assert.Contains("which is an address of the ACME Server's own host; this ACME Server does not", outcome.Error?.Detail);
        Assert.Empty(probe.Fetched);
    }

    [Fact]
    public async Task Tells_a_client_nothing_about_a_redirect_to_an_address_of_its_own_host()
    {
        StubAddressResolver resolver = new();
        resolver.Addresses["internal.example.test"] = [IPAddress.Parse("198.51.100.7")];
        StubProbe probe = new();
        probe.Responses[new Uri(WellKnown)] = new OutboundHttpResponse(
            302,
            string.Empty,
            "http://internal.example.test/.well-known/acme-challenge/" + Token);
        Http01ChallengeValidator validator = new(
            probe, resolver, ValidationTargets.Policy(new ValidationOptions(), "198.51.100.7"), TimeProvider.System);

        ChallengeValidationOutcome outcome = await validator.ValidateAsync(
            Request(s_dnsName), TestContext.Current.CancellationToken);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:connection",
                $"Fetching {WellKnown} followed a redirect to a host this ACME Server does not validate against."),
            outcome.Error);
        Assert.Equal(new Uri(WellKnown), Assert.Single(probe.Fetched));
    }

    [Fact]
    public async Task Reports_a_name_with_no_address_as_a_connection_error()
    {
        StubAddressResolver resolver = new() { Default = [] };

        ChallengeValidationOutcome outcome = await ValidateAsync(new StubProbe(), resolver);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:connection",
                "www.example.test has no address the key authorization could be fetched from."),
            outcome.Error);
    }

    [Fact]
    public async Task Reports_a_redirect_to_a_host_with_no_address_without_naming_it()
    {
        StubAddressResolver resolver = new();
        resolver.Addresses["nowhere.example.test"] = [];
        StubProbe probe = new();
        probe.Responses[new Uri(WellKnown)] = new OutboundHttpResponse(
            301,
            string.Empty,
            "http://nowhere.example.test/.well-known/acme-challenge/" + Token);

        ChallengeValidationOutcome outcome = await ValidateAsync(probe, resolver);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:connection",
                $"Fetching {WellKnown} followed a redirect to a host with no address."),
            outcome.Error);
    }

    [Fact]
    public async Task Reports_a_redirect_to_a_host_name_the_platform_will_not_resolve_without_naming_it()
    {
        // Every label is legal and the URL is well-formed, but the name is 304 characters long.
        string host = string.Join('.', Enumerable.Repeat(new string('a', 60), 5));
        const string first = "http://192.0.2.10/.well-known/acme-challenge/" + Token;
        StubProbe probe = new();
        probe.Responses[new Uri(first)] = new OutboundHttpResponse(302, string.Empty, $"http://{host}/");
        Http01ChallengeValidator validator = new(probe, new PlatformAddressResolver(), ValidationTargets.Policy(new ValidationOptions()), TimeProvider.System);

        ChallengeValidationOutcome outcome = await validator.ValidateAsync(
            Request(new Identifier(IdentifierType.Ip, "192.0.2.10")),
            TestContext.Current.CancellationToken);

        Assert.Equal("urn:ietf:params:acme:error:connection", outcome.Error?.Type);
        Assert.DoesNotContain(host, outcome.Error!.Detail, StringComparison.Ordinal);
        Assert.Single(probe.Fetched);
    }

    [Theory]
    [InlineData(5, 60, "it is longer than 255 octets")]
    [InlineData(2, 70, "a label is empty or longer than 63 octets")]
    public async Task Refuses_a_redirect_to_a_host_name_too_long_for_DNS_without_resolving_or_naming_it(
        int labels,
        int labelLength,
        string fault)
    {
        // Uri accepts both: the first as a DNS name, the second, its labels over 63 characters, as a basic host.
        string host = string.Join('.', Enumerable.Repeat(new string('a', labelLength), labels));
        StubAddressResolver resolver = new();
        StubProbe probe = new();
        probe.Responses[new Uri(WellKnown)] = new OutboundHttpResponse(302, string.Empty, $"http://{host}/");

        ChallengeValidationOutcome outcome = await ValidateAsync(probe, resolver);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:connection",
                $"Fetching {WellKnown} followed a redirect to a host name DNS cannot resolve: {fault}."),
            outcome.Error);
        Assert.Equal(["www.example.test"], resolver.Resolved);
    }

    [Theory]
    [InlineData("")]
    [InlineData(".")]
    public async Task Resolves_a_redirect_to_a_host_name_of_exactly_255_octets(string trailingDot)
    {
        string label = new('a', 63);
        string host = $"{label}.{label}.{label}.{new string('a', 61)}{trailingDot}";
        StubAddressResolver resolver = new();
        StubProbe probe = new();
        probe.Responses[new Uri(WellKnown)] = new OutboundHttpResponse(302, string.Empty, $"http://{host}/");
        probe.Responses[new Uri($"http://{host}/")] = new OutboundHttpResponse(200, KeyAuthorization);

        ChallengeValidationOutcome outcome = await ValidateAsync(probe, resolver);

        Assert.True(outcome.Succeeded, outcome.Error?.Detail);
        Assert.Equal(["www.example.test", host], resolver.Resolved);
    }

    [Fact]
    public async Task Holds_an_internationalized_redirect_host_to_the_limits_in_its_ASCII_form()
    {
        // 443 octets in UTF-8, but its ASCII form, xn--4caaa… in each label, is 247 characters.
        string host = string.Join('.', Enumerable.Repeat(new string('ä', 55), 4));
        StubAddressResolver resolver = new();
        StubProbe probe = new();
        probe.Responses[new Uri(WellKnown)] = new OutboundHttpResponse(302, string.Empty, $"http://{host}/");
        probe.Responses[new Uri($"http://{host}/")] = new OutboundHttpResponse(200, KeyAuthorization);

        ChallengeValidationOutcome outcome = await ValidateAsync(probe, resolver);

        Assert.True(outcome.Succeeded, outcome.Error?.Detail);
        Assert.Equal(["www.example.test", host], resolver.Resolved);
    }

    [Theory]
    [InlineData("­.example.test")]
    [InlineData("​.example.test")]
    public async Task Refuses_a_redirect_to_a_host_name_with_no_ASCII_form_without_resolving_fetching_or_naming_it(string host)
    {
        // Uri accepts the URL, but the label maps to nothing, so the HTTP stack throws a
        // UriFormatException when it writes the request's Host header.
        StubAddressResolver resolver = new();
        StubProbe probe = new();
        probe.Responses[new Uri(WellKnown)] = new OutboundHttpResponse(302, string.Empty, $"http://{host}/");

        ChallengeValidationOutcome outcome = await ValidateAsync(probe, resolver);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:connection",
                $"Fetching {WellKnown} followed a redirect to a host name DNS cannot resolve: " +
                "it has no ASCII form under the rules for internationalized names."),
            outcome.Error);
        Assert.Equal(["www.example.test"], resolver.Resolved);
        Assert.Equal([new Uri(WellKnown)], probe.Fetched);
    }

    [Fact]
    public async Task Says_an_Identifier_too_long_for_DNS_is_one_it_cannot_resolve()
    {
        // newOrder refuses such an Identifier; this is the same rule applied to the first hop.
        Identifier identifier = new(IdentifierType.Dns, new string('a', 64) + ".example.test");
        StubAddressResolver resolver = new();
        StubProbe probe = new();

        ChallengeValidationOutcome outcome = await Validator(probe, resolver)
            .ValidateAsync(Request(identifier), TestContext.Current.CancellationToken);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:connection",
                $"{identifier.Value} is not a name DNS can resolve: a label is empty or longer than 63 octets."),
            outcome.Error);
        Assert.Empty(resolver.Resolved);
        Assert.Empty(probe.Fetched);
    }

    [Fact]
    public async Task Reports_a_name_that_does_not_resolve_as_a_connection_error_in_its_own_words()
    {
        SocketException failure = new((int)SocketError.HostNotFound, Marker);
        StubAddressResolver resolver = new() { Failure = failure };

        ChallengeValidationOutcome outcome = await ValidateAsync(new StubProbe(), resolver);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:connection",
                $"Fetching {WellKnown} failed: the host name does not resolve."),
            outcome.Error);
        Assert.Same(failure, outcome.Cause);
    }

    [Theory]
    [InlineData("http://www.example.test:8080/challenge")]
    [InlineData("ftp://www.example.test/challenge")]
    [InlineData("gopher://www.example.test/_x")]
    [InlineData("javascript:alert(1)")]
    [InlineData("data:text/plain,key")]
    [InlineData("file:///C:/Windows/win.ini")]
    public async Task Refuses_a_redirect_that_is_not_http_or_https_on_port_80_or_443(string location)
    {
        // As Boulder does: a redirect must not be able to point the ACME Server at an arbitrary
        // port on an internal host.
        StubProbe probe = new();
        probe.Responses[new Uri(WellKnown)] = new OutboundHttpResponse(301, string.Empty, location);

        ChallengeValidationOutcome outcome = await ValidateAsync(probe);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:incorrectResponse",
                $"Fetching {WellKnown} redirected to {location}, which is not http or https on port 80 or 443."),
            outcome.Error);
        Assert.Single(probe.Fetched);
    }

    [Fact]
    public async Task Refuses_a_second_redirect_to_another_port_without_naming_where_it_led()
    {
        const string onward = "http://www.example.test/first/" + Token;
        StubProbe probe = new();
        probe.Responses[new Uri(WellKnown)] = new OutboundHttpResponse(301, string.Empty, onward);
        probe.Responses[new Uri(onward)] = new OutboundHttpResponse(301, string.Empty, "http://www.example.test:8080/x");

        ChallengeValidationOutcome outcome = await ValidateAsync(probe);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:incorrectResponse",
                $"Fetching {WellKnown} followed a redirect to a URL that is not http or https on port 80 or 443."),
            outcome.Error);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("http://[not a url")]
    public async Task Refuses_a_redirect_without_a_usable_Location(string? location)
    {
        StubProbe probe = new();
        probe.Responses[new Uri(WellKnown)] = new OutboundHttpResponse(301, string.Empty, location);

        ChallengeValidationOutcome outcome = await ValidateAsync(probe);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:incorrectResponse",
                $"Fetching {WellKnown} answered 301 without a usable Location header."),
            outcome.Error);
    }

    [Fact]
    public async Task Refuses_a_second_redirect_without_a_usable_Location_without_naming_its_status()
    {
        const string onward = "http://www.example.test/first/" + Token;
        StubProbe probe = new();
        probe.Responses[new Uri(WellKnown)] = new OutboundHttpResponse(301, string.Empty, onward);
        probe.Responses[new Uri(onward)] = new OutboundHttpResponse(302, string.Empty);

        ChallengeValidationOutcome outcome = await ValidateAsync(probe);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:incorrectResponse",
                $"Fetching {WellKnown} followed a redirect that answered without a usable Location header."),
            outcome.Error);
    }

    [Fact]
    public async Task Gives_up_after_ten_redirects()
    {
        StubProbe probe = new() { Default = new OutboundHttpResponse(301, string.Empty, WellKnown) };

        ChallengeValidationOutcome outcome = await ValidateAsync(probe);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:incorrectResponse",
                $"Fetching {WellKnown} redirected more than 10 times."),
            outcome.Error);
        Assert.Equal(11, probe.Fetched.Count);
    }

    [Fact]
    public async Task Reports_a_status_other_than_200_as_an_incorrect_response()
    {
        // The first hop is the Identifier's own host, so what it answered is a server owner's news
        // about their own server and is reported in full.
        ChallengeValidationOutcome outcome = await ValidateAsync(new StubProbe { Default = new OutboundHttpResponse(403, KeyAuthorization) });

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:incorrectResponse",
                $"Fetching {WellKnown} answered 403 rather than 200."),
            outcome.Error);
    }

    [Fact]
    public async Task Does_not_report_what_a_host_a_redirect_led_to_answered()
    {
        // ADR 0044: the status code of a redirect target is the oracle half of the exposure #46
        // described. The Diagnostic Log keeps the whole chain.
        const string onward = "http://www.example.test/first/" + Token;
        StubProbe probe = new();
        probe.Responses[new Uri(WellKnown)] = new OutboundHttpResponse(301, string.Empty, onward);
        probe.Responses[new Uri(onward)] = new OutboundHttpResponse(403, string.Empty);

        ChallengeValidationOutcome outcome = await ValidateAsync(probe);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:incorrectResponse",
                $"Fetching {WellKnown} followed a redirect that did not answer 200."),
            outcome.Error);
    }

    [Theory]
    [InlineData(Token + ".someone-else")]
    [InlineData(Token + ". nDNtTFB6VKzMzOSxRMlAe1Y5A7KCa0Cbqe8XAhcSGV0")]
    [InlineData(Token + ".\r\nnDNtTFB6VKzMzOSxRMlAe1Y5A7KCa0Cbqe8XAhcSGV0")]
    [InlineData(Token + "\t.nDNtTFB6VKzMzOSxRMlAe1Y5A7KCa0Cbqe8XAhcSGV0")]
    [InlineData(KeyAuthorization + "\nextra")]
    [InlineData(KeyAuthorization + " and some other text")]
    [InlineData("<html>" + KeyAuthorization + "</html>")]
    [InlineData(KeyAuthorization + KeyAuthorization)]
    public async Task Compares_the_whole_trimmed_body_and_not_a_key_authorization_inside_it(string body)
    {
        // RFC 8555 §8.3: only whitespace at the ends is ignored. Whitespace inside the value, or the
        // key authorization amid other text, is not the key authorization; a search for it would be.
        StubProbe probe = new() { Default = new OutboundHttpResponse(200, body) };

        ChallengeValidationOutcome outcome = await ValidateAsync(probe);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:unauthorized",
                $"The key authorization at {WellKnown} is not the one for this Account and Challenge. " +
                "Check that the response was published by the client holding this Account's key."),
            outcome.Error);
        Assert.Single(probe.Fetched);
    }

    [Fact]
    public async Task Reports_a_response_over_the_cap_as_unauthorized_naming_the_cap()
    {
        // #60: the host was reached and answered, with a default page or an error page rather
        // than the key authorization. That is not a connection problem.
        StubProbe probe = new() { Default = new OutboundHttpResponse(200, "<html>", Oversized: true) };

        ChallengeValidationOutcome outcome = await ValidateAsync(probe);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:unauthorized",
                $"The response at {WellKnown} is larger than 4096 bytes, so it is not the key authorization. " +
                "A web server serving a default page or an error page for this path is the usual cause."),
            outcome.Error);
    }

    [Fact]
    public async Task Does_not_report_the_size_of_what_a_redirect_led_to()
    {
        // ADR 0044: of a redirect target only equality with the key authorization is reported.
        const string onward = "http://www.example.test/first/" + Token;
        StubProbe probe = new();
        probe.Responses[new Uri(WellKnown)] = new OutboundHttpResponse(301, string.Empty, onward);
        probe.Responses[new Uri(onward)] = new OutboundHttpResponse(200, "<html>", Oversized: true);

        ChallengeValidationOutcome outcome = await ValidateAsync(probe);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:unauthorized",
                $"The key authorization at {WellKnown} is not the one for this Account and Challenge. " +
                "Check that the response was published by the client holding this Account's key."),
            outcome.Error);
    }

    [Fact]
    public async Task Reports_the_status_of_an_oversized_error_page_rather_than_its_size()
    {
        // A detailed IIS 404 page runs past the cap; the status is the line the server owner needs.
        StubProbe probe = new() { Default = new OutboundHttpResponse(404, "<html>", Oversized: true) };

        ChallengeValidationOutcome outcome = await ValidateAsync(probe);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:incorrectResponse",
                $"Fetching {WellKnown} answered 404 rather than 200."),
            outcome.Error);
    }

    [Fact]
    public async Task Follows_a_redirect_whose_body_is_over_the_cap()
    {
        const string onward = "https://www.example.test/.well-known/acme-challenge/" + Token;
        StubProbe probe = new();
        probe.Responses[new Uri(WellKnown)] = new OutboundHttpResponse(301, "<html>", onward, Oversized: true);
        probe.Responses[new Uri(onward)] = new OutboundHttpResponse(200, KeyAuthorization);

        ChallengeValidationOutcome outcome = await ValidateAsync(probe);

        Assert.True(outcome.Succeeded);
    }

    [Theory]
    [InlineData(HttpRequestError.Unknown, "the request failed")]
    [InlineData(HttpRequestError.ConnectionError, "the connection failed")]
    [InlineData(HttpRequestError.SecureConnectionError, "the TLS handshake failed")]
    [InlineData(HttpRequestError.ResponseEnded, "the connection closed before the response was complete")]
    [InlineData(HttpRequestError.InvalidResponse, "the response is not valid HTTP")]
    [InlineData(HttpRequestError.HttpProtocolError, "the response is not valid HTTP")]
    public async Task Reports_a_transport_failure_as_a_connection_error_in_its_own_words(HttpRequestError error, string words)
    {
        // The transport's message is platform text and goes to the Diagnostic Log only (ADR 0086).
        HttpRequestException failure = new(error, Marker);

        ChallengeValidationOutcome outcome = await ValidateAsync(new StubProbe { Failure = failure });

        Assert.Equal(
            new ChallengeError("urn:ietf:params:acme:error:connection", $"Fetching {WellKnown} failed: {words}."),
            outcome.Error);
        Assert.Same(failure, outcome.Cause);
    }

    [Fact]
    public async Task Reports_a_socket_failure_inside_the_transport_in_its_own_words()
    {
        HttpRequestException failure = new(
            HttpRequestError.ConnectionError,
            Marker,
            new SocketException((int)SocketError.ConnectionRefused, Marker));

        ChallengeValidationOutcome outcome = await ValidateAsync(new StubProbe { Failure = failure });

        Assert.Equal(
            new ChallengeError("urn:ietf:params:acme:error:connection", $"Fetching {WellKnown} failed: the connection was refused."),
            outcome.Error);
    }

    [Fact]
    public async Task Reports_a_body_that_broke_off_as_a_connection_error_without_its_wording()
    {
        // What the transport says of the length it expected is the size of what may be a
        // redirect's answer, which the client does not learn (ADR 0044).
        HttpIOException broken = new(
            HttpRequestError.ResponseEnded,
            "The response ended prematurely, with at least 95 additional bytes expected.");

        ChallengeValidationOutcome outcome = await ValidateAsync(new StubProbe { Failure = broken });

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:connection",
                $"Fetching {WellKnown} failed: the response ended before its body was complete, or its body could not be read."),
            outcome.Error);
    }

    [Fact]
    public async Task Names_each_address_tried_when_none_of_them_connected()
    {
        // The HTTP stack wraps what its connect callback throws.
        AddressConnectException none = new(
            System.Net.Sockets.SocketError.TimedOut,
            "No address could be connected to: 2001:db8::10 timed out after 10 seconds; 192.0.2.10 refused the connection");

        ChallengeValidationOutcome outcome = await ValidateAsync(
            new StubProbe { Failure = new HttpRequestException("Error while copying content.", none) });

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:connection",
                $"Fetching {WellKnown} failed: No address could be connected to: 2001:db8::10 timed out after 10 seconds; 192.0.2.10 refused the connection."),
            outcome.Error);
    }

    [Fact]
    public async Task Reports_the_transport_timeout_as_a_connection_error()
    {
        ChallengeValidationOutcome outcome = await ValidateAsync(new StubProbe { Failure = new TaskCanceledException("timed out") });

        Assert.Equal(
            new ChallengeError("urn:ietf:params:acme:error:connection", $"Fetching {WellKnown} timed out after 30 seconds."),
            outcome.Error);
    }

    [Fact]
    public async Task Lets_the_caller_s_own_cancellation_through()
    {
        // The engine is being stopped; that is not a failed attempt to record against the host.
        using CancellationTokenSource cancellation = new();
        StubProbe probe = new() { OnFetch = cancellation.Cancel, Failure = new OperationCanceledException(cancellation.Token) };
        Http01ChallengeValidator validator = Validator(probe);

        await Assert.ThrowsAsync<OperationCanceledException>(() => validator.ValidateAsync(Request(s_dnsName), cancellation.Token));
    }

    private sealed class StubProbe : IOutboundHttpProbe
    {
        public Dictionary<Uri, OutboundHttpResponse> Responses { get; } = [];

        public OutboundHttpResponse Default { get; init; } = new(404, string.Empty);

        public Exception? Failure { get; init; }

        public Action? OnFetch { get; init; }

        public List<OutboundHttpTarget> Targets { get; } = [];

        public IReadOnlyList<Uri> Fetched => [.. Targets.Select(target => target.Url)];

        public Task<OutboundHttpResponse> FetchAsync(OutboundHttpTarget target, CancellationToken cancellationToken)
        {
            Targets.Add(target);
            OnFetch?.Invoke();

            if (Failure is not null)
            {
                return Task.FromException<OutboundHttpResponse>(Failure);
            }

            return Task.FromResult(Responses.TryGetValue(target.Url, out OutboundHttpResponse? response) ? response : Default);
        }
    }
}
