using System.Buffers.Text;
using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using TameMyCerts.Acme.Server.Tests.Endpoints;
using TameMyCerts.Acme.Validation.Ports;
using TameMyCerts.Acme.Validation.Tests;

namespace TameMyCerts.Acme.Server.Tests.Harness;

/// <summary>
/// An ACME client of the harness's own: holds a key, fetches nonces, signs and posts. Embeds its
/// key until it has registered, and names its Account by <c>kid</c> afterwards, the way a real
/// client does.
/// </summary>
public sealed class AcmeTestClient : IDisposable
{
    public const string NewNonceUrl = AcmeServerHarness.BaseUrl + "/acme/new-nonce";
    public const string NewAccountUrl = AcmeServerHarness.BaseUrl + "/acme/new-account";

    public const string KeyChangeUrl = AcmeServerHarness.BaseUrl + "/acme/key-change";

    public const string LivenessUrl = AcmeServerHarness.BaseUrl + "/health/live";

    public const string ReadinessUrl = AcmeServerHarness.BaseUrl + "/health/ready";

    /// <summary>The one directory URL: what a client configures.</summary>
    public const string DirectoryUrl = AcmeServerHarness.BaseUrl + "/acme/directory";

    /// <summary>The <c>Link</c> every resource but the directory carries (RFC 8555 §7.1).</summary>
    public const string IndexLink = $"<{DirectoryUrl}>;rel=\"index\"";

    /// <summary>The newOrder URL, which the directory advertises.</summary>
    public const string NewOrderUrl = AcmeServerHarness.BaseUrl + "/acme/new-order";

    public AcmeTestClient(AcmeServerHarness harness, AcmeSigningKey? key = null)
    {
        Http = harness.CreateClient();
        Key = key ?? AcmeSigningKey.Es256();
    }

    public HttpClient Http { get; }

    public AcmeSigningKey Key { get; }

    /// <summary>The Account's URL once registered; the <c>kid</c> of every later request.</summary>
    public string? AccountUrl { get; set; }

    /// <summary>The identifier in <see cref="AccountUrl"/>: what the ACME Server's stores look an Account up by.</summary>
    public string AccountId => AccountUrl is string url ? url[(url.LastIndexOf('/') + 1)..] : throw new InvalidOperationException("Not registered.");

    /// <summary>The authoritative server <see cref="MakeReadyAsync"/> publishes a wildcard's record on; the test puts the zone there.</summary>
    public IPAddress WildcardNameServer { get; set; } = IPAddress.Parse("192.0.2.53");

    public async Task<string> NewNonceAsync(CancellationToken cancellationToken)
    {
        using HttpResponseMessage response = await Http.SendAsync(
            new HttpRequestMessage(HttpMethod.Head, NewNonceUrl),
            cancellationToken);

        return response.Headers.GetValues("Replay-Nonce").Single();
    }

    /// <summary>Signs and posts, after <paramref name="configure"/> has had its say on the request.</summary>
    public async Task<AcmeResponse> PostAsync(
        string url,
        string payload,
        CancellationToken cancellationToken,
        Action<JwsRequestBuilder>? configure = null)
    {
        JwsRequestBuilder builder = new(Key)
        {
            Url = url,
            Payload = payload,
            Nonce = await NewNonceAsync(cancellationToken),
        };

        if (AccountUrl is null)
        {
            builder.JwkJson = Key.Jwk;
        }
        else
        {
            builder.Kid = AccountUrl;
        }

        configure?.Invoke(builder);

        HttpResponseMessage response = await Http.PostAsync(url, builder.Build(), cancellationToken);

        return new AcmeResponse(response, await response.Content.ReadAsStringAsync(cancellationToken));
    }

    public async Task<AcmeResponse> RegisterAsync(
        CancellationToken cancellationToken,
        string payload = """{"termsOfServiceAgreed":true}""")
    {
        AcmeResponse response = await PostAsync(NewAccountUrl, payload, cancellationToken);
        AccountUrl = response.Location;

        return response;
    }

    /// <summary>
    /// Asks for the Account's key to be replaced (RFC 8555 §7.3.5): the keyChange object naming
    /// the Account and the old key, signed by the new key with that key embedded, is the payload
    /// of a request signed by the current key. Each JWS is open to tampering before it is built.
    /// The client keeps signing with its current key; a test that means to go on as the new key
    /// makes a client for it.
    /// </summary>
    public Task<AcmeResponse> RollKeyAsync(
        AcmeSigningKey newKey,
        CancellationToken cancellationToken,
        Action<JwsRequestBuilder>? configureInner = null,
        Action<JwsRequestBuilder>? configureOuter = null)
    {
        JwsRequestBuilder inner = new(newKey)
        {
            Url = KeyChangeUrl,
            JwkJson = newKey.Jwk,
            Payload = $$"""{"account":"{{AccountUrl}}","oldKey":{{Key.Jwk}}}""",
        };
        configureInner?.Invoke(inner);

        return PostAsync(KeyChangeUrl, inner.BuildJson(), cancellationToken, configureOuter);
    }

    /// <summary>The same Account, signing with another key: what a client is after a rollover.</summary>
    public AcmeTestClient WithKey(AcmeServerHarness harness, AcmeSigningKey key) => new(harness, key) { AccountUrl = AccountUrl };

    /// <summary>Places an Order with the given payload.</summary>
    public Task<AcmeResponse> NewOrderAsync(string payload, CancellationToken cancellationToken) =>
        PostAsync(NewOrderUrl, payload, cancellationToken);

    /// <summary>Places an Order for one DNS name naming a Profile, the way a client with a profile flag does.</summary>
    public Task<AcmeResponse> NewOrderWithProfileAsync(string profile, string dnsName, CancellationToken cancellationToken) =>
        NewOrderAsync(OrderPayload(profile, null, [("dns", dnsName)]), cancellationToken);

    /// <summary>The newOrder payload for the Identifiers, with a Profile and a Predecessor Certificate when given.</summary>
    public static string OrderPayload(string? profile, string? replaces, IReadOnlyList<(string Type, string Value)> identifiers) =>
        "{\"identifiers\":[" + string.Join(
            ",",
            identifiers.Select(identifier => $$"""{"type":"{{identifier.Type}}","value":"{{identifier.Value}}"}""")) + "]"
        + (replaces is null ? "" : $$""","replaces":"{{replaces}}" """.TrimEnd())
        + (profile is null ? "" : $$""","profile":"{{profile}}" """.TrimEnd()) + "}";

    /// <summary>The key authorization this client would publish for a token (RFC 8555 §8.1).</summary>
    public string KeyAuthorizationFor(string token) => token + "." + Key.Thumbprint;

    /// <summary>The well-known URL the ACME Server fetches to validate an http-01 Challenge for a host.</summary>
    public static Uri WellKnownUrl(string host, AcmeChallenge challenge) =>
        new($"http://{host}/.well-known/acme-challenge/{challenge.Token}");

    /// <summary>
    /// Publishes the key authorization at the well-known URL, the way a server owner's web server
    /// does, with the trailing newline one tends to add.
    /// </summary>
    public void PublishHttpResponse(AcmeServerHarness harness, string host, AcmeChallenge challenge) =>
        harness.OutboundHttpProbe.Responses[WellKnownUrl(host, challenge)] =
            new OutboundHttpResponse(200, KeyAuthorizationFor(challenge.Token) + "\n");

    /// <summary>
    /// Makes the host present the Validation Certificate for a Challenge (RFC 8737 §3), the way a
    /// server owner's client configures its TLS listener: an iPAddress name for an address, a
    /// dNSName otherwise, and the digest of the Key Authorization in the acmeIdentifier extension.
    /// </summary>
    public void PublishValidationCertificate(AcmeServerHarness harness, string host, AcmeChallenge challenge)
    {
        ValidationCertificateBuilder certificate = new ValidationCertificateBuilder().WithKeyAuthorization(KeyAuthorizationFor(challenge.Token));
        certificate = IPAddress.TryParse(host, out _) ? certificate.WithIpAddress(host) : certificate.WithDnsName(host);

        harness.TlsAlpnProbe.Handshakes[host] = new TlsAlpnHandshake("acme-tls/1", SslProtocols.Tls13, certificate.BuildDer());
    }

    /// <summary>
    /// Proves control of a DNS name over HTTP end to end: places the Order, publishes the
    /// response, asks for the attempt, and runs the cycle that performs it.
    /// </summary>
    public async Task<AcmeChallenge> ProveControlOverHttpAsync(
        AcmeServerHarness harness,
        string dnsName,
        CancellationToken cancellationToken)
    {
        AcmeChallenge challenge = await StartHttpChallengeAsync(dnsName, cancellationToken);
        PublishHttpResponse(harness, dnsName, challenge);
        await harness.RunBackgroundCycleAsync(cancellationToken);

        return challenge;
    }

    /// <summary>
    /// The TXT record this client would publish for a token (RFC 8555 §8.4): the SHA-256 digest
    /// of the key authorization, base64url.
    /// </summary>
    public string TextRecordFor(string token) =>
        Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(KeyAuthorizationFor(token))));

    /// <summary>Publishes the challenge record at a name on an authoritative server, the way a server owner's DNS change does.</summary>
    public void PublishTextRecord(AcmeServerHarness harness, IPAddress server, string name, AcmeChallenge challenge) =>
        harness.DnsResolver.Publish(server, new DnsRecord(name, DnsRecordType.Txt, TextRecordFor(challenge.Token)));

    /// <summary>Finds one challenge in a raw authorization body, the way a client picks the type it can do.</summary>
    public static AcmeChallenge ChallengeOf(string authorizationBody, string type)
    {
        using var document = JsonDocument.Parse(authorizationBody);
        JsonElement challenge = document.RootElement
            .GetProperty("challenges")
            .EnumerateArray()
            .Single(element => element.GetProperty("type").GetString() == type);

        return new AcmeChallenge(challenge.GetProperty("url").GetString()!, challenge.GetProperty("token").GetString()!);
    }

    /// <summary>The challenge types a raw authorization body offers, in the order it lists them.</summary>
    public static IReadOnlyList<string> ChallengeTypesOf(string authorizationBody)
    {
        using var document = JsonDocument.Parse(authorizationBody);

        return
        [
            .. document.RootElement
                .GetProperty("challenges")
                .EnumerateArray()
                .Select(element => element.GetProperty("type").GetString()!),
        ];
    }

    /// <summary>
    /// Places an Order for one DNS name and asks for its http-01 Challenge to be attempted, the
    /// way a client does once it has published its response. Returns the Challenge, with the Order
    /// and Authorization URLs it hangs off.
    /// </summary>
    public Task<AcmeChallenge> StartHttpChallengeAsync(string dnsName, CancellationToken cancellationToken) =>
        StartChallengeAsync(dnsName, "http-01", cancellationToken);

    /// <summary>As <see cref="StartHttpChallengeAsync"/>, for the dns-01 Challenge; the name may be a wildcard.</summary>
    public Task<AcmeChallenge> StartDnsChallengeAsync(string dnsName, CancellationToken cancellationToken) =>
        StartChallengeAsync(dnsName, "dns-01", cancellationToken);

    /// <summary>As <see cref="StartHttpChallengeAsync"/>, for the tls-alpn-01 Challenge.</summary>
    public Task<AcmeChallenge> StartTlsAlpnChallengeAsync(string dnsName, CancellationToken cancellationToken) =>
        StartChallengeAsync(dnsName, "tls-alpn-01", cancellationToken);

    private async Task<AcmeChallenge> StartChallengeAsync(string dnsName, string type, CancellationToken cancellationToken)
    {
        AcmeResponse order = await NewOrderAsync(
            $$"""{"identifiers":[{"type":"dns","value":"{{dnsName}}"}]}""",
            cancellationToken);
        string authorizationUrl = RawJson.Strings(order.Body, "authorizations").Single();
        AcmeResponse authorization = await PostAsync(authorizationUrl, "", cancellationToken);
        AcmeChallenge challenge = ChallengeOf(authorization.Body, type) with
        {
            OrderUrl = order.Location,
            AuthorizationUrl = authorizationUrl,
        };
        await PostAsync(challenge.Url, "{}", cancellationToken);

        return challenge;
    }

    /// <summary>
    /// Brings an Order for the given Identifiers to ready: places it, proves control of every
    /// Identifier — a wildcard over DNS at the given name server, anything else over HTTP — and
    /// runs the cycle that performs the Validations. Returns the Order as placed; its Location is
    /// the order URL.
    /// </summary>
    public Task<AcmeResponse> MakeReadyAsync(
        AcmeServerHarness harness,
        CancellationToken cancellationToken,
        params (string Type, string Value)[] identifiers) =>
        MakeReadyWithAsync(harness, null, null, cancellationToken, identifiers);

    /// <summary><see cref="MakeReadyAsync"/> for an Order that names a Profile, as a client with a profile flag places it.</summary>
    public Task<AcmeResponse> MakeReadyWithProfileAsync(
        AcmeServerHarness harness,
        string profile,
        CancellationToken cancellationToken,
        params (string Type, string Value)[] identifiers) =>
        MakeReadyWithAsync(harness, profile, null, cancellationToken, identifiers);

    /// <summary>
    /// <see cref="MakeReadyAsync"/> for a renewal: the Order names <paramref name="replaces"/> as
    /// the Predecessor Certificate it replaces, as the clients that implement RFC 9773 §5 do.
    /// </summary>
    public Task<AcmeResponse> MakeReadyReplacingAsync(
        AcmeServerHarness harness,
        string? replaces,
        CancellationToken cancellationToken,
        params (string Type, string Value)[] identifiers) =>
        MakeReadyWithAsync(harness, null, replaces, cancellationToken, identifiers);

    private async Task<AcmeResponse> MakeReadyWithAsync(
        AcmeServerHarness harness,
        string? profile,
        string? replaces,
        CancellationToken cancellationToken,
        params (string Type, string Value)[] identifiers)
    {
        AcmeResponse order = await NewOrderAsync(OrderPayload(profile, replaces, identifiers), cancellationToken);
        IReadOnlyList<string> authorizationUrls = RawJson.Strings(order.Body, "authorizations");
        IReadOnlyList<(string Type, string Value)> ordered = RawJson.Identifiers(order.Body);

        for (int index = 0; index < authorizationUrls.Count; index++)
        {
            AcmeResponse authorization = await PostAsync(authorizationUrls[index], "", cancellationToken);
            string value = ordered[index].Value;

            if (value.StartsWith("*.", StringComparison.Ordinal))
            {
                AcmeChallenge challenge = ChallengeOf(authorization.Body, "dns-01");
                PublishTextRecord(harness, WildcardNameServer, "_acme-challenge." + value[2..], challenge);
                await PostAsync(challenge.Url, "{}", cancellationToken);
            }
            else
            {
                AcmeChallenge challenge = ChallengeOf(authorization.Body, "http-01");
                PublishHttpResponse(harness, value, challenge);
                await PostAsync(challenge.Url, "{}", cancellationToken);
            }
        }

        await harness.RunBackgroundCycleAsync(cancellationToken);

        return order;
    }

    /// <summary>Finalizes an Order with a CSR (RFC 8555 §7.4).</summary>
    /// <summary>
    /// Registers, orders, proves control of every name and finalizes: one certificate for the
    /// key, as the faked Certification Authority issued it. The key stays with the caller.
    /// </summary>
    public async Task<X509Certificate2> ObtainCertificateAsync(
        AcmeServerHarness harness,
        AsymmetricAlgorithm key,
        CancellationToken cancellationToken,
        params string[] dnsNames)
    {
        await RegisterAsync(cancellationToken);
        AcmeResponse order = await MakeReadyAsync(harness, cancellationToken, [.. dnsNames.Select(name => ("dns", name))]);
        AcmeResponse finalized = await FinalizeAsync(order, CertificateSigningRequests.WithoutSubject(key, dnsNames), cancellationToken);
        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);

        return harness.CertificationAuthorityClient.Issued[^1];
    }

    public Task<AcmeResponse> FinalizeAsync(AcmeResponse order, byte[] certificateSigningRequest, CancellationToken cancellationToken) =>
        PostAsync(RawJson.Text(order.Body, "finalize"), CertificateSigningRequests.Payload(certificateSigningRequest), cancellationToken);

    /// <summary>
    /// The readiness report, read the way monitoring on the ACME Server's own host reads it: the
    /// report is served to callers on this host and to authenticated callers only.
    /// </summary>
    public static async Task<AcmeResponse> ReadinessAsync(AcmeServerHarness harness, CancellationToken cancellationToken)
    {
        // Put back afterwards: a test that reads the report in the middle of a client conversation
        // must not have the rest of that conversation arrive from somewhere else.
        // Monitoring on the host reaches the site directly, never through a reverse proxy in front.
        IPAddress? caller = harness.RemoteIpAddress;
        string[]? forwardedFor = harness.ForwardedFor;
        harness.RemoteIpAddress = IPAddress.Loopback;
        harness.ForwardedFor = null;

        try
        {
            using AcmeTestClient client = new(harness);

            return await client.GetAsync(ReadinessUrl, cancellationToken);
        }
        finally
        {
            harness.RemoteIpAddress = caller;
            harness.ForwardedFor = forwardedFor;
        }
    }

    /// <summary>A plain GET, the way a client fetches renewal information or a certificate it was handed a URL for.</summary>
    public async Task<AcmeResponse> GetAsync(string url, CancellationToken cancellationToken)
    {
        HttpResponseMessage response = await Http.GetAsync(url, cancellationToken);

        return new AcmeResponse(response, await response.Content.ReadAsStringAsync(cancellationToken));
    }

    /// <summary>The certificate URL of the Account's one Order, read back from the order resource.</summary>
    public async Task<string> CertificateUrlAsync(CancellationToken cancellationToken)
    {
        AcmeResponse orders = await PostAsync(AccountUrl + "/orders", "", cancellationToken);
        string orderUrl = RawJson.Strings(orders.Body, "orders").Single();
        AcmeResponse order = await PostAsync(orderUrl, "", cancellationToken);

        return RawJson.Text(order.Body, "certificate");
    }

    /// <summary>
    /// The identifier renewal information is asked with (RFC 9773 §4.1), built the way a client
    /// builds it: from the certificate's own authority key identifier extension and serial
    /// number bytes.
    /// </summary>
    public static string CertificateIdOf(X509Certificate2 certificate)
    {
        ReadOnlyMemory<byte> keyIdentifier = certificate.Extensions
            .OfType<X509AuthorityKeyIdentifierExtension>()
            .Single()
            .KeyIdentifier!.Value;

        return Base64Url.EncodeToString(keyIdentifier.Span) + "." + Base64Url.EncodeToString(certificate.SerialNumberBytes.Span);
    }

    public void Dispose()
    {
        Http.Dispose();
        Key.Dispose();
    }
}

/// <summary>One challenge as a client read it out of an authorization object.</summary>
public sealed record AcmeChallenge(string Url, string Token)
{
    public string? OrderUrl { get; init; }

    public string? AuthorizationUrl { get; init; }
}

/// <summary>A response and its raw body, which is what is asserted on.</summary>
public sealed record AcmeResponse(HttpResponseMessage Response, string Body)
{
    public HttpStatusCode StatusCode => Response.StatusCode;

    public string? ContentType => Response.Content.Headers.ContentType?.MediaType;

    public string? Location => Response.Headers.Location?.ToString();

    public string? ReplayNonce => Header("Replay-Nonce");

    /// <summary>Every <c>Link</c> header value, in the order the server sent them.</summary>
    public IReadOnlyList<string> Links =>
        Response.Headers.TryGetValues("Link", out IEnumerable<string>? values) ? [.. values] : [];

    public string? Header(string name) =>
        Response.Headers.TryGetValues(name, out IEnumerable<string>? values) ? values.Single() : null;
}
