using System.Diagnostics.CodeAnalysis;
using System.Formats.Asn1;
using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// <c>tls-alpn-01</c> at the port: which Identifiers it can prove control of, what handshake it
/// asks for, and how it judges what the handshake yielded (RFC 8737 §3, RFC 8738 §6).
/// </summary>
public sealed class TlsAlpn01ChallengeValidatorTests
{
    private const string Token = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA";
    private const string KeyAuthorization = Token + ".nDNtTFB6VKzMzOSxRMlAe1Y5A7KCa0Cbqe8XAhcSGV0";
    private const string Target = "www.example.test:443";

    private const string Connection = "urn:ietf:params:acme:error:connection";
    private const string Tls = "urn:ietf:params:acme:error:tls";
    private const string Unauthorized = "urn:ietf:params:acme:error:unauthorized";

    /// <summary>Platform text, naming an address of no Identifier: none of it may reach a Challenge's error.</summary>
    private const string Marker = "Exception from 198.51.100.99";

    private static readonly Identifier s_dnsName = new(IdentifierType.Dns, "www.example.test");
    private static readonly Identifier s_ipv4 = new(IdentifierType.Ip, "192.0.2.10");
    private static readonly Identifier s_ipv6 = new(IdentifierType.Ip, "2001:db8::1");

    /// <summary>The Validation Certificate a well-behaved client presents for the DNS name.</summary>
    private static ValidationCertificateBuilder Conforming() =>
        new ValidationCertificateBuilder().WithDnsName("www.example.test").WithKeyAuthorization(KeyAuthorization);

    private static TlsAlpnHandshake Handshake(
        byte[]? certificate,
        string? protocol = "acme-tls/1",
        SslProtocols version = SslProtocols.Tls13) => new(protocol, version, certificate);

    private static TlsAlpn01ChallengeValidator Validator(
        StubProbe probe,
        StubAddressResolver? resolver = null,
        ValidationOptions? options = null) =>
        new(probe, resolver ?? new StubAddressResolver(), ValidationTargets.Policy(options ?? new ValidationOptions()), TimeProvider.System);

    private static Task<ChallengeValidationOutcome> ValidateAsync(StubProbe probe, Identifier? identifier = null) =>
        Validator(probe).ValidateAsync(
            new ChallengeValidationRequest(identifier ?? s_dnsName, Token, KeyAuthorization),
            TestContext.Current.CancellationToken);

    [Theory]
    [InlineData(IdentifierType.Dns, "www.example.test", true)]
    [InlineData(IdentifierType.Ip, "192.0.2.10", true)]
    [InlineData(IdentifierType.Dns, "*.example.test", false)]
    public void Supports_anything_a_TLS_connection_can_be_made_to_which_a_wildcard_cannot(IdentifierType type, string value, bool supported)
    {
        TlsAlpn01ChallengeValidator validator = Validator(new StubProbe());

        Assert.Equal(supported, validator.Supports(new Identifier(type, value)));
    }

    [Fact]
    public async Task Handshakes_with_the_name_on_port_443_and_accepts_a_conforming_Validation_Certificate()
    {
        StubProbe probe = new() { Result = Handshake(Conforming().BuildDer()) };

        ChallengeValidationOutcome outcome = await ValidateAsync(probe);

        Assert.True(outcome.Succeeded);
        TlsAlpnTarget target = Assert.Single(probe.Handshakes);
        Assert.Equal("www.example.test", target.Host);
        Assert.Equal(443, target.Port);
        Assert.Equal("www.example.test", target.ServerName);
        Assert.Equal([StubAddressResolver.Documentation], target.Addresses);
    }

    [Theory]
    [InlineData(SslProtocols.Tls12)]
    [InlineData(SslProtocols.Tls13)]
    public async Task Accepts_TLS_1_2_and_later(SslProtocols version)
    {
        StubProbe probe = new() { Result = Handshake(Conforming().BuildDer(), version: version) };

        ChallengeValidationOutcome outcome = await ValidateAsync(probe);

        Assert.True(outcome.Succeeded);
    }

    [Theory]
    [InlineData("192.0.2.10", "10.2.0.192.in-addr.arpa")]
    [InlineData("2001:db8::1", "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa")]
    public async Task Connects_to_an_IP_address_directly_and_sends_its_reverse_mapping_as_server_name(string address, string serverName)
    {
        // RFC 8738 §4 skips resolution; §6 puts the reverse mapping in the SNI, since RFC 6066
        // forbids an address literal there, and wants a single iPAddress in the certificate.
        Identifier identifier = new(IdentifierType.Ip, address);
        byte[] certificate = new ValidationCertificateBuilder().WithIpAddress(address).WithKeyAuthorization(KeyAuthorization).BuildDer();
        StubProbe probe = new() { Result = Handshake(certificate) };

        ChallengeValidationOutcome outcome = await ValidateAsync(probe, identifier);

        Assert.True(outcome.Succeeded);
        TlsAlpnTarget target = Assert.Single(probe.Handshakes);
        Assert.Equal(address, target.Host);
        Assert.Equal(443, target.Port);
        Assert.Equal(serverName, target.ServerName);
        Assert.Equal([IPAddress.Parse(address)], target.Addresses);
    }

    [Fact]
    public async Task Compares_the_dNSName_case_insensitively()
    {
        // RFC 8737 §3: "The comparison of dNSNames MUST be case insensitive."
        byte[] certificate = new ValidationCertificateBuilder().WithDnsName("WWW.Example.TEST").WithKeyAuthorization(KeyAuthorization).BuildDer();

        ChallengeValidationOutcome outcome = await ValidateAsync(new StubProbe { Result = Handshake(certificate) });

        Assert.True(outcome.Succeeded);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("h2")]
    public async Task Refuses_a_handshake_that_did_not_negotiate_acme_tls_1(string? protocol)
    {
        // A host that ignores ALPN negotiates nothing; one that speaks only something else would
        // normally refuse the handshake outright. Either way, nothing it presents is a proof.
        ChallengeValidationOutcome outcome = await ValidateAsync(new StubProbe { Result = Handshake(Conforming().BuildDer(), protocol) });

        Assert.Equal(
            new ChallengeError(
                Tls,
                $"{Target} did not negotiate the acme-tls/1 protocol. " +
                "The host does not answer tls-alpn-01, or another TLS server is answering on port 443."),
            outcome.Error);
    }

    [Fact]
    [SuppressMessage(
        "Security",
        "CA5397:Do not use deprecated SslProtocols values",
        Justification = "The test is about refusing this version, not offering it; 768 is TLS 1.1, named by value because the enum member is obsolete.")]
    public async Task Refuses_a_TLS_version_below_1_2()
    {
        // RFC 8737 §4. The version offered is the operating system's choice; the version
        // negotiated is judged here, so the host is told what it did rather than left guessing.
        var tls11 = (SslProtocols)768;

        ChallengeValidationOutcome outcome = await ValidateAsync(new StubProbe { Result = Handshake(Conforming().BuildDer(), version: tls11) });

        Assert.Equal(
            new ChallengeError(Tls, $"{Target} negotiated Tls11, which is below TLS 1.2; RFC 8737 requires TLS 1.2 or later."),
            outcome.Error);
    }

    [Fact]
    public async Task Reports_a_handshake_that_presented_no_certificate()
    {
        ChallengeValidationOutcome outcome = await ValidateAsync(new StubProbe { Result = Handshake(null) });

        Assert.Equal(new ChallengeError(Tls, $"{Target} presented no certificate."), outcome.Error);
    }

    [Fact]
    public async Task Reports_a_certificate_that_cannot_be_read()
    {
        ChallengeValidationOutcome outcome = await ValidateAsync(new StubProbe { Result = Handshake([1, 2, 3]) });

        Assert.Equal(new ChallengeError(Tls, $"{Target} presented a certificate that cannot be read."), outcome.Error);
    }

    [Fact]
    public async Task Reports_a_certificate_with_bytes_after_its_DER_as_one_that_cannot_be_read()
    {
        // The platform would read the conforming certificate out of it; what was presented is more.
        ChallengeValidationOutcome outcome = await ValidateAsync(new StubProbe { Result = Handshake([.. Conforming().BuildDer(), 0x00]) });

        Assert.Equal(new ChallengeError(Tls, $"{Target} presented a certificate that cannot be read."), outcome.Error);
    }

    [Fact]
    public Task Refuses_a_certificate_with_no_subject_alternative_name() =>
        AssertUnauthorizedAsync(
            new ValidationCertificateBuilder().WithKeyAuthorization(KeyAuthorization),
            "carries no subject alternative name");

    [Fact]
    public Task Names_the_subject_alternative_name_before_the_acmeIdentifier_when_both_are_wrong() =>
        AssertUnauthorizedAsync(new ValidationCertificateBuilder(), "carries no subject alternative name");

    [Fact]
    public Task Refuses_a_certificate_naming_more_than_the_Identifier() =>
        // RFC 8737 §3: "the dNSName being validated and no other entries". A listener's shared
        // certificate for many names proves control of none of them in particular.
        AssertUnauthorizedAsync(
            Conforming().WithDnsName("other.example.test"),
            "names more than one identifier in its subject alternative name, where only www.example.test may appear");

    [Fact]
    public Task Refuses_a_certificate_naming_another_DNS_name() =>
        AssertUnauthorizedAsync(
            new ValidationCertificateBuilder().WithDnsName("other.example.test").WithKeyAuthorization(KeyAuthorization),
            "does not name www.example.test in its subject alternative name");

    [Fact]
    public Task Refuses_a_certificate_whose_one_name_is_not_a_DNS_name_or_an_IP_address() =>
        AssertUnauthorizedAsync(
            new ValidationCertificateBuilder().WithEmailAddress("admin@example.test").WithKeyAuthorization(KeyAuthorization),
            "does not name www.example.test in its subject alternative name");

    [Fact]
    public Task Refuses_an_IP_address_in_the_certificate_for_a_DNS_name() =>
        AssertUnauthorizedAsync(
            new ValidationCertificateBuilder().WithIpAddress("192.0.2.10").WithKeyAuthorization(KeyAuthorization),
            "does not name www.example.test in its subject alternative name");

    [Fact]
    public Task Refuses_a_DNS_name_in_the_certificate_for_an_IP_address() =>
        AssertUnauthorizedAsync(
            new ValidationCertificateBuilder().WithDnsName("192.0.2.10").WithKeyAuthorization(KeyAuthorization),
            "does not name 192.0.2.10 in its subject alternative name",
            s_ipv4,
            "192.0.2.10:443");

    [Fact]
    public Task Refuses_a_certificate_naming_another_IP_address() =>
        AssertUnauthorizedAsync(
            new ValidationCertificateBuilder().WithIpAddress("192.0.2.11").WithKeyAuthorization(KeyAuthorization),
            "does not name 192.0.2.10 in its subject alternative name",
            s_ipv4,
            "192.0.2.10:443");

    [Fact]
    public Task Refuses_an_iPAddress_entry_that_is_neither_IPv4_nor_IPv6() =>
        // SEQUENCE { [7] OCTET STRING of five bytes }: not an address of any family.
        AssertUnauthorizedAsync(
            new ValidationCertificateBuilder()
                .WithRawSubjectAlternativeName([0x30, 0x07, 0x87, 0x05, 192, 0, 2, 10, 1])
                .WithKeyAuthorization(KeyAuthorization),
            "does not name 192.0.2.10 in its subject alternative name",
            s_ipv4,
            "192.0.2.10:443");

    [Fact]
    public Task Refuses_a_subject_alternative_name_extension_that_cannot_be_read() =>
        // An OCTET STRING where the GeneralNames SEQUENCE should be.
        AssertUnauthorizedAsync(
            new ValidationCertificateBuilder().WithRawSubjectAlternativeName([0x04, 0x01, 0x00]).WithKeyAuthorization(KeyAuthorization),
            "carries a subject alternative name extension that cannot be read");

    [Fact]
    public Task Refuses_a_subject_alternative_name_extension_with_bytes_after_its_names() =>
        // SEQUENCE { dNSName www.example.test }, then an encoded NULL: RFC 5280 §4.1 has extnValue
        // hold exactly the DER of GeneralNames, as the reader for the CSR and the issued certificate
        // already requires.
        AssertUnauthorizedAsync(
            new ValidationCertificateBuilder()
                .WithRawSubjectAlternativeName([0x30, 0x12, 0x82, 0x10, .. "www.example.test"u8, 0x05, 0x00])
                .WithKeyAuthorization(KeyAuthorization),
            "carries a subject alternative name extension that cannot be read");

    [Fact]
    public Task Refuses_a_certificate_without_the_acmeIdentifier_extension() =>
        AssertUnauthorizedAsync(
            new ValidationCertificateBuilder().WithDnsName("www.example.test"),
            "carries no acmeIdentifier extension (1.3.6.1.5.5.7.1.31)");

    [Fact]
    public Task Refuses_an_acmeIdentifier_extension_that_is_not_critical() =>
        // RFC 8737 §3: critical "so that the certificate isn't inadvertently used by non-ACME software".
        AssertUnauthorizedAsync(
            Conforming().WithAcmeIdentifierNotCritical(),
            "does not mark its acmeIdentifier extension critical");

    [Fact]
    public Task Refuses_the_digest_of_another_key_authorization() =>
        AssertUnauthorizedAsync(
            new ValidationCertificateBuilder().WithDnsName("www.example.test").WithKeyAuthorization(Token + ".someone-else"),
            "does not carry the digest of the Key Authorization for this Account and Challenge in its acmeIdentifier extension");

    [Fact]
    public Task Refuses_a_digest_of_the_wrong_length() =>
        AssertUnauthorizedAsync(
            new ValidationCertificateBuilder().WithDnsName("www.example.test").WithDigest(new byte[31]),
            "does not carry the digest of the Key Authorization for this Account and Challenge in its acmeIdentifier extension");

    [Theory]
    [InlineData(new byte[] { 0x02, 0x01, 0x05 })]
    [InlineData(new byte[] { 0x04, 0x01, 0x00, 0x04, 0x01, 0x00 })]
    public Task Refuses_an_acmeIdentifier_extension_that_is_not_a_single_OCTET_STRING(byte[] value) =>
        // An INTEGER, and two OCTET STRINGs where RFC 8737 §3 defines exactly one.
        AssertUnauthorizedAsync(
            new ValidationCertificateBuilder().WithDnsName("www.example.test").WithRawAcmeIdentifier(value),
            "carries an acmeIdentifier extension that is not a single OCTET STRING");

    /// <summary>A subject alternative name extension naming the one DNS name.</summary>
    private static X509Extension SubjectAlternativeName(string dnsName)
    {
        SubjectAlternativeNameBuilder names = new();
        names.AddDnsName(dnsName);

        return names.Build();
    }

    /// <summary>An acmeIdentifier extension, critical, holding the digest of the Key Authorization given.</summary>
    private static X509Extension AcmeIdentifier(string keyAuthorization)
    {
        AsnWriter writer = new(AsnEncodingRules.DER);
        writer.WriteOctetString(ValidationCertificateBuilder.DigestOf(keyAuthorization));

        return new X509Extension(ValidationCertificate.AcmeIdentifierOid, writer.Encode(), critical: true);
    }

    // RFC 5280 §4.2: a certificate carries each extension at most once. A repeated one is refused
    // before any other check reads it, and the detail names only its OID, never what either copy
    // says, so a second subject alternative name naming another host is not quoted.

    [Fact]
    public Task Refuses_a_second_subject_alternative_name_extension_naming_another_host_without_naming_it() =>
        AssertUnauthorizedAsync(
            Conforming().WithAdditionalExtension(SubjectAlternativeName("other.example.test")),
            "carries the extension 2.5.29.17 more than once");

    [Fact]
    public Task Refuses_the_Identifier_named_once_in_each_of_two_subject_alternative_name_extensions() =>
        AssertUnauthorizedAsync(
            Conforming().WithAdditionalExtension(SubjectAlternativeName("www.example.test")),
            "carries the extension 2.5.29.17 more than once");

    [Fact]
    public Task Refuses_a_Validation_Certificate_that_repeats_the_subject_alternative_name_extension_empty() =>
        // An empty second copy adds no entry, so counting entries alone would let it through.
        AssertUnauthorizedAsync(
            Conforming().WithAdditionalExtension(new X509Extension("2.5.29.17", [0x30, 0x00], false)),
            "carries the extension 2.5.29.17 more than once");

    [Fact]
    public Task Refuses_a_Validation_Certificate_that_repeats_the_acmeIdentifier_extension() =>
        // The first copy holds the right digest; reading only the first would let it through.
        AssertUnauthorizedAsync(
            Conforming().WithAdditionalExtension(AcmeIdentifier(Token + ".someone-else")),
            $"carries the extension {ValidationCertificate.AcmeIdentifierOid} more than once");

    [Fact]
    public Task A_second_acmeIdentifier_extension_does_not_rescue_a_first_with_the_wrong_digest() =>
        AssertUnauthorizedAsync(
            new ValidationCertificateBuilder()
                .WithDnsName("www.example.test")
                .WithKeyAuthorization(Token + ".someone-else")
                .WithAdditionalExtension(AcmeIdentifier(KeyAuthorization)),
            $"carries the extension {ValidationCertificate.AcmeIdentifierOid} more than once");

    [Fact]
    public Task Refuses_any_repeated_extension_not_only_the_two_it_judges() =>
        AssertUnauthorizedAsync(
            Conforming()
                .WithAdditionalExtension(new X509BasicConstraintsExtension(false, false, 0, false))
                .WithAdditionalExtension(new X509BasicConstraintsExtension(false, false, 0, false)),
            "carries the extension 2.5.29.19 more than once");

    [Fact]
    public async Task Reports_a_refused_or_unreachable_connection_as_a_connection_error()
    {
        SocketException refused = new((int)SocketError.ConnectionRefused, Marker);

        ChallengeValidationOutcome outcome = await ValidateAsync(new StubProbe { Failure = refused });

        Assert.Equal(new ChallengeError(Connection, $"Connecting to {Target} failed: the connection was refused."), outcome.Error);
        Assert.Same(refused, outcome.Cause);
    }

    [Fact]
    public async Task Brackets_an_IPv6_address_in_the_problem_detail()
    {
        ChallengeValidationOutcome outcome = await ValidateAsync(
            new StubProbe { Failure = new SocketException((int)SocketError.HostUnreachable) },
            s_ipv6);

        Assert.StartsWith("Connecting to [2001:db8::1]:443 failed: ", outcome.Error!.Detail);
    }

    [Fact]
    public async Task Refuses_to_handshake_with_an_address_the_Identifier_resolves_to_naming_the_reason()
    {
        // ADR 0044: the same policy as http-01, and for the same reason. There are no redirects
        // here, so nothing narrows what the detail says.
        StubAddressResolver resolver = new() { Default = [IPAddress.Loopback] };
        StubProbe probe = new();

        ChallengeValidationOutcome outcome = await Validator(probe, resolver).ValidateAsync(
            new ChallengeValidationRequest(s_dnsName, Token, KeyAuthorization),
            TestContext.Current.CancellationToken);

        Assert.Equal(
            new ChallengeError(
                Connection,
                "www.example.test resolves to 127.0.0.1, which is a loopback address; this ACME Server "
                    + "does not validate against it."),
            outcome.Error);
        Assert.Empty(probe.Handshakes);
    }

    [Fact]
    public async Task Refuses_to_handshake_with_an_Identifier_naming_an_address_it_will_not_connect_to()
    {
        StubProbe probe = new();

        ChallengeValidationOutcome outcome = await Validator(probe).ValidateAsync(
            new ChallengeValidationRequest(new Identifier(IdentifierType.Ip, "127.0.0.1"), Token, KeyAuthorization),
            TestContext.Current.CancellationToken);

        Assert.Equal(
            new ChallengeError(
                Connection,
                "'127.0.0.1' is a loopback address, which this ACME Server does not validate against."),
            outcome.Error);
    }

    [Fact]
    public async Task Reports_a_name_with_no_address_as_a_connection_error()
    {
        StubAddressResolver resolver = new() { Default = [] };

        ChallengeValidationOutcome outcome = await Validator(new StubProbe(), resolver).ValidateAsync(
            new ChallengeValidationRequest(s_dnsName, Token, KeyAuthorization),
            TestContext.Current.CancellationToken);

        Assert.Equal(
            new ChallengeError(Connection, "www.example.test has no address a TLS connection could be made to."),
            outcome.Error);
    }

    [Fact]
    public async Task Reports_a_failed_handshake_as_a_TLS_error_in_its_own_words()
    {
        // What the TLS stack says is platform text, for the Diagnostic Log only (ADR 0086).
        AuthenticationException failed = new(Marker, new IOException(Marker));

        ChallengeValidationOutcome outcome = await ValidateAsync(new StubProbe { Failure = failed });

        Assert.Equal(new ChallengeError(Tls, $"The TLS handshake with {Target} failed."), outcome.Error);
        Assert.Same(failed, outcome.Cause);
    }

    [Fact]
    public async Task Reports_a_connection_dropped_during_the_handshake_as_a_TLS_error()
    {
        IOException reset = new(Marker);

        ChallengeValidationOutcome outcome = await ValidateAsync(new StubProbe { Failure = reset });

        Assert.Equal(new ChallengeError(Tls, $"The connection to {Target} broke off during the TLS handshake."), outcome.Error);
        Assert.Same(reset, outcome.Cause);
    }

    [Fact]
    public async Task Reports_the_attempt_timeout_as_a_connection_error()
    {
        ChallengeValidationOutcome outcome = await ValidateAsync(new StubProbe { Failure = new TaskCanceledException("timed out") });

        Assert.Equal(new ChallengeError(Connection, $"{Target} did not complete a TLS handshake within 30 seconds."), outcome.Error);
    }

    [Fact]
    public async Task Lets_the_caller_s_own_cancellation_through()
    {
        // The engine is being stopped; that is not a failed attempt to record against the host.
        using CancellationTokenSource cancellation = new();
        StubProbe probe = new() { OnHandshake = cancellation.Cancel, Failure = new OperationCanceledException(cancellation.Token) };
        TlsAlpn01ChallengeValidator validator = Validator(probe);

        await Assert.ThrowsAsync<OperationCanceledException>(() => validator.ValidateAsync(
            new ChallengeValidationRequest(s_dnsName, Token, KeyAuthorization),
            cancellation.Token));
    }

    private static async Task AssertUnauthorizedAsync(
        ValidationCertificateBuilder certificate,
        string fault,
        Identifier? identifier = null,
        string target = Target)
    {
        ChallengeValidationOutcome outcome = await ValidateAsync(new StubProbe { Result = Handshake(certificate.BuildDer()) }, identifier);

        Assert.Equal(
            new ChallengeError(
                Unauthorized,
                $"The Validation Certificate presented by {target} {fault}. " +
                "Check that it was created by the client holding this Account's key, for this Challenge."),
            outcome.Error);
    }

    private sealed class StubProbe : ITlsAlpnProbe
    {
        public TlsAlpnHandshake? Result { get; init; }

        public Exception? Failure { get; init; }

        public Action? OnHandshake { get; init; }

        public List<TlsAlpnTarget> Handshakes { get; } = [];

        public Task<TlsAlpnHandshake> HandshakeAsync(TlsAlpnTarget target, CancellationToken cancellationToken)
        {
            Handshakes.Add(target);
            OnHandshake?.Invoke();

            return Failure is not null ? Task.FromException<TlsAlpnHandshake>(Failure) : Task.FromResult(Result!);
        }
    }

    [Theory]
    [InlineData(new byte[] { 0x24, 0x80, 0x04, 0x20 }, new byte[] { 0x00, 0x00 })]
    [InlineData(new byte[] { 0x24, 0x22, 0x04, 0x20 }, new byte[0])]
    [InlineData(new byte[] { 0x04, 0x81, 0x20 }, new byte[0])]
    [InlineData(new byte[] { 0x04, 0x84, 0x00, 0x00, 0x00, 0x20 }, new byte[0])]
    [InlineData(new byte[] { 0x04, 0x84, 0x7F, 0xFF, 0xFF, 0xFF }, new byte[0])]
    [InlineData(new byte[] { 0x84, 0x20 }, new byte[0])]
    public Task Refuses_the_right_digest_in_anything_but_one_DER_OCTET_STRING(byte[] before, byte[] after) =>
        AssertUnauthorizedAsync(
            new ValidationCertificateBuilder()
                .WithDnsName("www.example.test")
                .WithRawAcmeIdentifier([.. before, .. ValidationCertificateBuilder.DigestOf(KeyAuthorization), .. after]),
            "carries an acmeIdentifier extension that is not a single OCTET STRING");
}
