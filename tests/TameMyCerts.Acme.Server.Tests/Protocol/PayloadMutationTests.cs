using System.Buffers.Text;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using TameMyCerts.Acme.Server.Tests.Endpoints;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Server.Tests.Protocol;

/// <summary>
/// Seeded mutations of the payload of every signed request but finalize, which
/// <see cref="JwsMutationTests"/> covers (#1116): newAccount, newOrder, an Account update, an
/// Authorization's deactivation, a Challenge response, revokeCert and the keyChange object. Each
/// mutated payload is signed again by the key the request needs, so it gets past the signature
/// into the code that reads it. Whatever the payload has become, the answer is never a server error
/// and carries a fresh nonce (RFC 8555 §6.5, §6.7); a refusal changes no state, submits nothing to
/// the Certification Authority, revokes nothing and queues no Validation; and an acceptance does
/// exactly what the payload, read as RFC 8259 and RFC 7515 read it (a repeated member counts by its
/// lexically last value, an unknown one is ignored), asks for.
/// </summary>
public sealed class PayloadMutationTests
{
    private const string DnsName = "www.example.test";
    private const string RevokeCertUrl = AcmeServerHarness.BaseUrl + "/acme/revoke-cert";

    /// <summary>The one profile of the catalog, spelled as the catalog spells it.</summary>
    private const string Profile = "AcmeWebServer";

    private static readonly IPAddress s_nameServer = IPAddress.Parse("192.0.2.53");

    public enum Endpoint
    {
        NewAccount,
        NewOrder,
        AccountUpdate,
        AuthorizationDeactivation,
        ChallengeResponse,
        Revocation,
        KeyChange,
    }

    /// <summary>Every endpoint with its seed and the fewest mutations its run checks.</summary>
    public static TheoryData<Endpoint, int, int> Endpoints => new()
    {
        { Endpoint.NewAccount, 9131, 106 },
        { Endpoint.NewOrder, 9132, 148 },
        { Endpoint.AccountUpdate, 9133, 80 },
        { Endpoint.AuthorizationDeactivation, 9134, 53 },
        { Endpoint.ChallengeResponse, 9135, 53 },
        { Endpoint.Revocation, 9136, 80 },
        { Endpoint.KeyChange, 9137, 202 },
    };

    [Theory]
    [MemberData(nameof(Endpoints))]
    public Task A_mutated_payload_is_answered_without_a_server_error_and_changes_only_what_its_reading_asks_for(Endpoint endpoint, int seed, int minimum) =>
        JudgeAsync(endpoint, payload => MutationsOf(payload, seed), minimum);

    /// <summary>
    /// Sends each mutation of the endpoint's honest payload, judged as the seeded run judges it,
    /// and fails on any finding, on fewer than <paramref name="minimum"/> mutations checked, or
    /// when none was accepted. What <see cref="Mutations.MutationRegressions"/> replays a reported
    /// payload through.
    /// </summary>
    internal static async Task JudgeAsync(Endpoint endpoint, Func<string, IEnumerable<Mutation>> mutationsOf, int minimum)
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        using Scenario scenario = await Scenario.ArrangeAsync(endpoint, harness, cancellationToken);
        FakeCertificationAuthorityClient authority = harness.CertificationAuthorityClient;
        string state = await DatabaseState.OfAsync(harness, cancellationToken);
        MutationFindings findings = new();
        int accepted = 0;

        foreach (Mutation mutation in mutationsOf(scenario.Payload))
        {
            byte[] payload = mutation.Apply(Encoding.UTF8.GetBytes(scenario.Payload));
            int submissions = authority.Submissions.Count;
            int revocations = authority.Revocations.Count;
            AcmeResponse response = await scenario.SendAsync(payload, cancellationToken);

            await findings.CheckAsync(mutation, payload, async () =>
            {
                string before = state;
                state = await DatabaseState.OfAsync(harness, cancellationToken);

                if ((int)response.StatusCode >= 500)
                {
                    return $"answered {(int)response.StatusCode}: {response.Body}";
                }

                if (response.ReplayNonce is null)
                {
                    return $"answered {(int)response.StatusCode} without a Replay-Nonce: {response.Body}";
                }

                if (!response.Response.IsSuccessStatusCode)
                {
                    return authority.Submissions.Count != submissions || authority.Revocations.Count != revocations || state != before
                        ? $"refused the payload with {response.Body} and still changed state, submitted or revoked"
                        : null;
                }

                accepted++;

                if (authority.Submissions.Count != submissions || (authority.Revocations.Count != revocations && endpoint is not Endpoint.Revocation))
                {
                    return $"accepted the payload with {response.Body} and submitted to or revoked at the Certification Authority";
                }

                Accepted outcome = new(response, Reading.Of(payload), before, state, authority.Revocations.Count - revocations);
                string? violation = outcome.Reading is null
                    ? $"accepted a payload that is no JSON object: {response.Body}"
                    : scenario.Check(outcome);

                // An acceptance may have used up what the request acts on: an Authorization
                // deactivated, a certificate revoked, a key rolled over.
                await scenario.RearrangeAsync(outcome, cancellationToken);
                state = await DatabaseState.OfAsync(harness, cancellationToken);

                return violation;
            });
        }

        findings.AssertNone(minimum);

        // Some mutations leave the request meaning what it meant, a member nobody knows added say:
        // the run reached what the endpoint does, not only the refusals before it. The Challenge
        // response's honest payload is itself declined, and the mutations that drop its
        // ancestorDomain are the ones accepted.
        Assert.True(accepted >= 1, $"No mutation of the {endpoint} payload was accepted.");
    }

    private static AcmeServerHarness Harness()
    {
        AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec(Profile))
            .WithSetting("Acme:RateLimiting:Enabled", "false")
            .WithList("Acme:Validation:OfferedChallengeTypes", "http-01", "dns-persist-01");
        harness.DnsResolver.WithZone("example.test", "ns1.example.test", s_nameServer);

        return harness;
    }

    /// <summary>
    /// The payload's members changed and added, each time with a value of another type or one a
    /// typed reader has to refuse, and its bytes changed at random, which mostly makes it no JSON.
    /// </summary>
    private static IEnumerable<Mutation> MutationsOf(string payload, int seed) =>
        Mutator.JsonMembers(payload)
            .Concat(Mutator.JsonMembers(payload, adding: true))
            .Concat(Mutator.Bytes(Encoding.UTF8.GetBytes(payload), seed, 12));

    /// <summary>A flattened JWS over the header and the payload bytes as they are, signed by the key.</summary>
    private static byte[] Signed(AcmeSigningKey key, string header, byte[] payload)
    {
        string protectedPart = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(header));
        string payloadPart = Base64Url.EncodeToString(payload);
        string signature = Base64Url.EncodeToString(key.Sign(Encoding.ASCII.GetBytes(protectedPart + "." + payloadPart)));

        return Encoding.UTF8.GetBytes($$"""{"protected":"{{protectedPart}}","payload":"{{payloadPart}}","signature":"{{signature}}"}""");
    }

    private static async Task<AcmeResponse> PostAsync(AcmeTestClient client, string url, byte[] body, CancellationToken cancellationToken)
    {
        using ByteArrayContent content = new(body);
        content.Headers.ContentType = MediaTypeHeaderValue.Parse(JwsRequestBuilder.JoseContentType);
        HttpResponseMessage response = await client.Http.PostAsync(url, content, cancellationToken);

        return new AcmeResponse(response, await response.Content.ReadAsStringAsync(cancellationToken));
    }

    /// <summary>Signs the payload with the client's key, naming its Account, and posts it.</summary>
    private static async Task<AcmeResponse> PostAsAccountAsync(AcmeTestClient client, string url, byte[] payload, CancellationToken cancellationToken)
    {
        string nonce = await client.NewNonceAsync(cancellationToken);
        string header = $$"""{"alg":"{{client.Key.Algorithm}}","nonce":"{{nonce}}","url":"{{url}}","kid":"{{client.AccountUrl}}"}""";

        return await PostAsync(client, url, Signed(client.Key, header, payload), cancellationToken);
    }

    private static async Task<(string AuthorizationUrl, string AuthorizationBody)> PlaceOrderAsync(AcmeTestClient client, CancellationToken cancellationToken)
    {
        AcmeResponse order = await client.NewOrderAsync($$"""{"identifiers":[{"type":"dns","value":"{{DnsName}}"}]}""", cancellationToken);
        string authorizationUrl = RawJson.Strings(order.Body, "authorizations").Single();
        AcmeResponse authorization = await client.PostAsync(authorizationUrl, "", cancellationToken);

        return (authorizationUrl, authorization.Body);
    }

    private static string? StatusOf(string body)
    {
        try
        {
            using var document = JsonDocument.Parse(body);

            return document.RootElement.TryGetProperty("status", out JsonElement status) ? status.GetString() : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>The lines one state has that the other has not.</summary>
    private static string[] Added(string before, string after) => [.. after.Split('\n').Except(before.Split('\n'), StringComparer.Ordinal)];

    /// <summary>What an accepted mutation came to: the answer, the payload as read, the state on either side, and how many revocations it caused.</summary>
    private sealed record Accepted(AcmeResponse Response, Reading? Reading, string Before, string After, int Revocations);

    /// <summary>
    /// A payload read the way RFC 8259 and RFC 7515 allow: a JSON object whose repeated members
    /// count by their lexically last value.
    /// </summary>
    private sealed class Reading
    {
        private readonly Dictionary<string, JsonElement> _members;

        private Reading(Dictionary<string, JsonElement> members) => _members = members;

        public static Reading? Of(byte[] payload)
        {
            try
            {
                // Bytes that are no UTF-8 read as U+FFFD. RFC 8259 §9 lets a parser accept them,
                // and one that reads only the members it knows meets them only in a member it
                // ignores, as a name no member has or a value nobody reads: the request means what
                // it would with U+FFFD in their place.
                using var document = JsonDocument.Parse(Encoding.UTF8.GetString(payload));

                return document.RootElement.ValueKind is JsonValueKind.Object ? new Reading(LastValues(document.RootElement)) : null;
            }
            catch (JsonException)
            {
                return null;
            }
        }

        public static Dictionary<string, JsonElement> LastValues(JsonElement json)
        {
            Dictionary<string, JsonElement> values = new(StringComparer.Ordinal);

            foreach (JsonProperty member in json.EnumerateObject())
            {
                values[member.Name] = member.Value.Clone();
            }

            return values;
        }

        /// <summary>Whether the member is there at all, whatever its value.</summary>
        public bool Has(string name) => _members.ContainsKey(name);

        /// <summary>Whether the member is absent or JSON null: what a reader of an optional member takes as not sent.</summary>
        public bool IsAbsent(string name) => !_members.TryGetValue(name, out JsonElement value) || value.ValueKind is JsonValueKind.Null;

        public JsonElement? Member(string name) => _members.TryGetValue(name, out JsonElement value) ? value : null;

        /// <summary>The member's text, or null when it is absent, no string, or a string no .NET string can hold.</summary>
        public string? Text(string name) => _members.TryGetValue(name, out JsonElement value) ? TextOf(value) : null;

        public static string? TextOf(JsonElement value)
        {
            if (value.ValueKind is not JsonValueKind.String)
            {
                return null;
            }

            try
            {
                return value.GetString();
            }
            catch (InvalidOperationException)
            {
                return null;
            }
        }

        /// <summary>The member as a boolean, null when it is absent, null, or no boolean.</summary>
        public bool? Boolean(string name) =>
            _members.TryGetValue(name, out JsonElement value) && value.ValueKind is JsonValueKind.True or JsonValueKind.False ? value.GetBoolean() : null;
    }

    /// <summary>One endpoint: its honest payload, how a payload is sent, and what an acceptance must have done.</summary>
    private abstract class Scenario(AcmeServerHarness harness, AcmeTestClient client) : IDisposable
    {
        protected AcmeServerHarness Harness => harness;

        protected AcmeTestClient Client { get; set; } = client;

        /// <summary>The payload an honest client sends now, which the mutations are applied to.</summary>
        public abstract string Payload { get; }

        public static async Task<Scenario> ArrangeAsync(Endpoint endpoint, AcmeServerHarness harness, CancellationToken cancellationToken)
        {
            AcmeTestClient client = new(harness);

            if (endpoint is not Endpoint.NewAccount)
            {
                await client.RegisterAsync(cancellationToken);
            }

            Scenario scenario = endpoint switch
            {
                Endpoint.NewAccount => new NewAccount(harness, client),
                Endpoint.NewOrder => new NewOrder(harness, client),
                Endpoint.AccountUpdate => new AccountUpdate(harness, client),
                Endpoint.AuthorizationDeactivation => new AuthorizationDeactivation(harness, client),
                Endpoint.ChallengeResponse => new ChallengeResponse(harness, client),
                Endpoint.Revocation => new Revocation(harness, client),
                _ => new KeyChange(harness, client),
            };
            await scenario.RearrangeAsync(null, cancellationToken);

            return scenario;
        }

        public abstract Task<AcmeResponse> SendAsync(byte[] payload, CancellationToken cancellationToken);

        /// <summary>What is wrong with an acceptance, or null when it did what the payload asks for.</summary>
        public abstract string? Check(Accepted outcome);

        /// <summary>Gets what the honest payload acts on ready: at the start (with no outcome) and after an acceptance that used it up.</summary>
        public virtual Task RearrangeAsync(Accepted? outcome, CancellationToken cancellationToken) => Task.CompletedTask;

        public virtual void Dispose() => Client.Dispose();
    }

    /// <summary>A registration (RFC 8555 §7.3), each time with a key that has no Account yet.</summary>
    private sealed class NewAccount(AcmeServerHarness harness, AcmeTestClient client) : Scenario(harness, client)
    {
        private AcmeSigningKey? _key;

        public override string Payload => """{"termsOfServiceAgreed":true,"contact":["mailto:admin@example.test"],"onlyReturnExisting":false}""";

        public override async Task<AcmeResponse> SendAsync(byte[] payload, CancellationToken cancellationToken)
        {
            _key?.Dispose();
            _key = AcmeSigningKey.Es256();
            string nonce = await Client.NewNonceAsync(cancellationToken);
            string header = $$"""{"alg":"{{_key.Algorithm}}","nonce":"{{nonce}}","url":"{{AcmeTestClient.NewAccountUrl}}","jwk":{{_key.Jwk}}}""";

            return await PostAsync(Client, AcmeTestClient.NewAccountUrl, Signed(_key, header, payload), cancellationToken);
        }

        public override string? Check(Accepted outcome)
        {
            // A registration also records the key in the Account's key history.
            string[] added = [.. Added(outcome.Before, outcome.After).Where(line => !line.StartsWith("key history ", StringComparison.Ordinal))];

            if (outcome.Reading!.Boolean("onlyReturnExisting") is true)
            {
                return $"registered a key that had no Account although the payload asks only for an existing one: {outcome.Response.Body}";
            }

            if (outcome.Response.StatusCode is not HttpStatusCode.Created || StatusOf(outcome.Response.Body) is not "valid")
            {
                return $"answered {(int)outcome.Response.StatusCode} for a key that had no Account: {outcome.Response.Body}";
            }

            return added.Length is 1 && added[0].StartsWith("account ", StringComparison.Ordinal) && added[0].Contains($" {_key!.Thumbprint} ", StringComparison.Ordinal)
                ? null
                : $"registered something other than one Account for the key that signed: {string.Join("; ", added)}";
        }

        public override void Dispose()
        {
            _key?.Dispose();
            base.Dispose();
        }
    }

    /// <summary>An Order (RFC 8555 §7.4) for one DNS name, naming the Profile.</summary>
    private sealed class NewOrder(AcmeServerHarness harness, AcmeTestClient client) : Scenario(harness, client)
    {
        public override string Payload => $$"""{"identifiers":[{"type":"dns","value":"{{DnsName}}"}],"profile":"{{Profile}}"}""";

        public override Task<AcmeResponse> SendAsync(byte[] payload, CancellationToken cancellationToken) =>
            PostAsAccountAsync(Client, AcmeTestClient.NewOrderUrl, payload, cancellationToken);

        public override string? Check(Accepted outcome)
        {
            Reading reading = outcome.Reading!;

            if (!reading.IsAbsent("notBefore") || !reading.IsAbsent("notAfter"))
            {
                return $"accepted a requested validity period: {outcome.Response.Body}";
            }

            if (outcome.Response.StatusCode is not HttpStatusCode.Created)
            {
                return $"answered {(int)outcome.Response.StatusCode} to a new Order: {outcome.Response.Body}";
            }

            if (IdentifiersOf(reading) is not HashSet<string> asked)
            {
                return $"placed an Order for identifiers that do not read as a list of identifier objects: {outcome.Response.Body}";
            }

            HashSet<string> placed = [.. RawJson.Identifiers(outcome.Response.Body).Select(identifier => $"{identifier.Type}:{identifier.Value}".ToLowerInvariant())];

            if (!placed.SetEquals(asked))
            {
                return $"placed an Order for {string.Join(", ", placed)} where the payload asks for {string.Join(", ", asked)}";
            }

            string? profile = reading.IsAbsent("profile") ? null : reading.Text("profile");

            if (!reading.IsAbsent("profile") && profile is null)
            {
                return $"placed an Order for a profile that is no string: {outcome.Response.Body}";
            }

            if (profile is null)
            {
                return null;
            }

            // A profile is matched case-insensitively, as AD CS matches a template's name, and
            // the Order carries it as the catalog spells it (#1177).
            string? placedProfile = ProfileOf(outcome.Response.Body);

            if (!string.Equals(placedProfile, profile, StringComparison.OrdinalIgnoreCase))
            {
                return $"placed an Order for another profile than the payload's '{profile}': {outcome.Response.Body}";
            }

            return placedProfile == Profile
                ? null
                : $"placed an Order for the payload's '{profile}' spelled otherwise than the catalog's '{Profile}': {outcome.Response.Body}";
        }

        private static HashSet<string>? IdentifiersOf(Reading reading)
        {
            if (reading.Member("identifiers") is not { ValueKind: JsonValueKind.Array } identifiers)
            {
                return null;
            }

            HashSet<string> asked = new(StringComparer.Ordinal);

            foreach (JsonElement identifier in identifiers.EnumerateArray())
            {
                if (identifier.ValueKind is not JsonValueKind.Object)
                {
                    return null;
                }

                Dictionary<string, JsonElement> members = Reading.LastValues(identifier);

                if (!members.TryGetValue("type", out JsonElement type) || Reading.TextOf(type) is not string typeText
                    || !members.TryGetValue("value", out JsonElement value) || Reading.TextOf(value) is not string valueText)
                {
                    return null;
                }

                asked.Add($"{typeText}:{valueText}".ToLowerInvariant());
            }

            return asked;
        }

        private static string? ProfileOf(string body)
        {
            using var document = JsonDocument.Parse(body);

            return document.RootElement.TryGetProperty("profile", out JsonElement profile) ? profile.GetString() : null;
        }
    }

    /// <summary>An update of the Account (RFC 8555 §7.3.2), the way certbot posts back the object it was handed.</summary>
    private sealed class AccountUpdate(AcmeServerHarness harness, AcmeTestClient client) : Scenario(harness, client)
    {
        public override string Payload => """{"status":"valid","contact":["mailto:admin@example.test"]}""";

        public override Task<AcmeResponse> SendAsync(byte[] payload, CancellationToken cancellationToken) =>
            PostAsAccountAsync(Client, Client.AccountUrl!, payload, cancellationToken);

        public override string? Check(Accepted outcome)
        {
            // The mutations never spell "deactivated", so nothing they send asks for anything:
            // RFC 8555 §7.3.2 has every other status and member ignored.
            if (outcome.Reading!.Text("status") is "deactivated")
            {
                return null;
            }

            return StatusOf(outcome.Response.Body) is "valid" && outcome.After == outcome.Before
                ? null
                : $"changed the Account for a payload that asks for nothing: {outcome.Response.Body}";
        }
    }

    /// <summary>An Authorization given up (RFC 8555 §7.5.2).</summary>
    private sealed class AuthorizationDeactivation(AcmeServerHarness harness, AcmeTestClient client) : Scenario(harness, client)
    {
        private string? _authorizationUrl;

        public override string Payload => """{"status":"deactivated"}""";

        public override Task<AcmeResponse> SendAsync(byte[] payload, CancellationToken cancellationToken) =>
            PostAsAccountAsync(Client, _authorizationUrl!, payload, cancellationToken);

        public override string? Check(Accepted outcome)
        {
            Reading reading = outcome.Reading!;
            string? status = StatusOf(outcome.Response.Body);

            if (reading.Text("status") is "deactivated")
            {
                return status is "deactivated" && Added(outcome.Before, outcome.After).Any(line => line.StartsWith("authorization ", StringComparison.Ordinal) && line.Contains(" Deactivated ", StringComparison.OrdinalIgnoreCase))
                    ? null
                    : $"did not deactivate the Authorization the payload gives up: {outcome.Response.Body}";
            }

            if (!reading.IsAbsent("status"))
            {
                return $"accepted a status other than deactivated: {outcome.Response.Body}";
            }

            return status is "pending" && outcome.After == outcome.Before
                ? null
                : $"changed the Authorization for a payload that asks for nothing: {outcome.Response.Body}";
        }

        public override async Task RearrangeAsync(Accepted? outcome, CancellationToken cancellationToken)
        {
            if (outcome is null || StatusOf(outcome.Response.Body) is not "pending")
            {
                (_authorizationUrl, _) = await PlaceOrderAsync(Client, cancellationToken);
            }
        }
    }

    /// <summary>
    /// The response to a <c>dns-persist-01</c> Challenge (RFC 8555 §7.5.1), naming an
    /// ancestorDomain, which this ACME Server declines (#1092): only a mutation that drops the
    /// member asks for something it does.
    /// </summary>
    private sealed class ChallengeResponse(AcmeServerHarness harness, AcmeTestClient client) : Scenario(harness, client)
    {
        private string? _challengeUrl;

        public override string Payload => """{"ancestorDomain":"example.test"}""";

        public override Task<AcmeResponse> SendAsync(byte[] payload, CancellationToken cancellationToken) =>
            PostAsAccountAsync(Client, _challengeUrl!, payload, cancellationToken);

        public override string? Check(Accepted outcome)
        {
            if (outcome.Reading!.Has("ancestorDomain"))
            {
                return $"accepted a response naming an ancestorDomain: {outcome.Response.Body}";
            }

            return StatusOf(outcome.Response.Body) is "processing"
                ? null
                : $"accepted the response without starting the Validation: {outcome.Response.Body}";
        }

        public override async Task RearrangeAsync(Accepted? outcome, CancellationToken cancellationToken)
        {
            (_, string authorization) = await PlaceOrderAsync(Client, cancellationToken);
            using var document = JsonDocument.Parse(authorization);
            _challengeUrl = document.RootElement.GetProperty("challenges").EnumerateArray()
                .Single(challenge => challenge.GetProperty("type").GetString() is "dns-persist-01")
                .GetProperty("url").GetString();
        }
    }

    /// <summary>A certificate revoked by the Account it was issued to (RFC 8555 §7.6), for superseded.</summary>
    private sealed class Revocation(AcmeServerHarness harness, AcmeTestClient client) : Scenario(harness, client)
    {
        private const int Superseded = 4;

        private X509Certificate2? _certificate;

        public override string Payload => $$"""{"certificate":"{{Base64Url.EncodeToString(_certificate!.RawData)}}","reason":{{Superseded}}}""";

        public override Task<AcmeResponse> SendAsync(byte[] payload, CancellationToken cancellationToken) =>
            PostAsAccountAsync(Client, RevokeCertUrl, payload, cancellationToken);

        public override string? Check(Accepted outcome)
        {
            Reading reading = outcome.Reading!;

            if (reading.Text("certificate") is not string certificate
                || !Base64Url.IsValid(certificate)
                || !Base64Url.DecodeFromChars(certificate).AsSpan().SequenceEqual(_certificate!.RawData))
            {
                return $"accepted a revocation whose certificate is not the one issued: {outcome.Response.Body}";
            }

            int? reason = reading.IsAbsent("reason") ? 0
                : reading.Member("reason") is { ValueKind: JsonValueKind.Number } number && number.TryGetInt32(out int code) ? code
                : null;

            if (reason is null)
            {
                return $"accepted a revocation reason that is no integer: {outcome.Response.Body}";
            }

            return outcome.Revocations is 1
                && Harness.CertificationAuthorityClient.Revocations[^1].SerialNumber == _certificate.SerialNumber
                && (int)Harness.CertificationAuthorityClient.Revocations[^1].Reason == reason
                ? null
                : $"accepted the revocation without revoking the certificate once for reason {reason}: {outcome.Revocations} revocations";
        }

        public override async Task RearrangeAsync(Accepted? outcome, CancellationToken cancellationToken)
        {
            using ECDsa key = CertificateSigningRequests.NewKey();
            AcmeResponse order = await Client.MakeReadyAsync(Harness, cancellationToken, ("dns", DnsName));
            AcmeResponse finalized = await Client.FinalizeAsync(order, CertificateSigningRequests.WithoutSubject(key, DnsName), cancellationToken);
            Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
            _certificate = Harness.CertificationAuthorityClient.Issued[^1];
        }
    }

    /// <summary>
    /// The keyChange object (RFC 8555 §7.3.5): the payload of the inner JWS, which the new key
    /// signs, carried in an outer JWS the Account's current key signs.
    /// </summary>
    private sealed class KeyChange(AcmeServerHarness harness, AcmeTestClient client) : Scenario(harness, client)
    {
        private AcmeSigningKey _newKey = AcmeSigningKey.Es256();

        public override string Payload => $$"""{"account":"{{Client.AccountUrl}}","oldKey":{{Client.Key.Jwk}}}""";

        public override async Task<AcmeResponse> SendAsync(byte[] payload, CancellationToken cancellationToken)
        {
            string innerHeader = $$"""{"alg":"{{_newKey.Algorithm}}","url":"{{AcmeTestClient.KeyChangeUrl}}","jwk":{{_newKey.Jwk}}}""";

            return await PostAsAccountAsync(Client, AcmeTestClient.KeyChangeUrl, Signed(_newKey, innerHeader, payload), cancellationToken);
        }

        public override string? Check(Accepted outcome)
        {
            Reading reading = outcome.Reading!;

            if (reading.Text("account") != Client.AccountUrl)
            {
                return $"rolled the key over for a keyChange object naming another Account: {outcome.Response.Body}";
            }

            if (reading.Member("oldKey") is not { ValueKind: JsonValueKind.Object } oldKey || !JwkByValue.NamesTheKey(oldKey, Client.Key.Jwk))
            {
                return $"rolled the key over for a keyChange object whose oldKey is not the current key: {outcome.Response.Body}";
            }

            return outcome.Response.StatusCode is HttpStatusCode.OK
                && Added(outcome.Before, outcome.After).Any(line => line.StartsWith("account ", StringComparison.Ordinal) && line.Contains($" {_newKey.Thumbprint} ", StringComparison.Ordinal))
                ? null
                : $"accepted the keyChange object without the Account taking the new key: {outcome.Response.Body}";
        }

        public override Task RearrangeAsync(Accepted? outcome, CancellationToken cancellationToken)
        {
            if (outcome is not null)
            {
                AcmeTestClient rolled = Client.WithKey(Harness, _newKey);
                Client.Dispose();
                Client = rolled;
                _newKey = AcmeSigningKey.Es256();
            }

            return Task.CompletedTask;
        }

        public override void Dispose()
        {
            _newKey.Dispose();
            base.Dispose();
        }
    }
}
