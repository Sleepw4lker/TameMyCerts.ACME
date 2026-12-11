using System.Net;
using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Server.Tests.Endpoints;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Server.Tests.Concurrency;

/// <summary>
/// Copies of one signed request, sent truly in parallel (<see cref="AllAtOnce"/>): what the
/// database's guards make of requests that meet at the server, rather than of an interleaving a
/// test arranged. Each copy is signed, with a nonce of its own unless the nonce is the race,
/// before the start barrier. SQL Server tier only, and run by hand there.
/// </summary>
public sealed class ParallelRequestTests
{
    private const string DnsName = "www.example.test";

    /// <summary>
    /// How many requests race for one nonce. A request does more before it reaches the nonce than
    /// the other races do before theirs, so the copies arrive there further apart; with eight, a
    /// nonce consumed by a read and then a delete was caught in two runs of five, with this many in
    /// every run.
    /// </summary>
    private const int NonceCopies = 32;

    /// <summary>What an Order is when a finalization that did not write the intent sees it.</summary>
    private static readonly string[] s_finalizedStatuses = ["processing", "valid"];

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    [Fact]
    public async Task Of_parallel_requests_carrying_one_nonce_exactly_one_is_served_and_the_rest_are_told_badNonce()
    {
        // RFC 8555 §6.5: a nonce is good for one request. The conditional delete decides which.
        AllAtOnce.RequireSqlServer();
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(cancellationToken);
        string nonce = await client.NewNonceAsync(cancellationToken);
        HttpContent[] requests =
        [
            .. Enumerable.Range(0, NonceCopies).Select(_ => Signed(client, client.AccountUrl!, "", nonce)),
        ];

        AcmeResponse[] responses = await AllAtOnce.RunAsync(
            NonceCopies,
            copy => SendAsync(client, client.AccountUrl!, requests[copy], cancellationToken));

        Assert.Single(responses, response => response.StatusCode is HttpStatusCode.OK);
        Assert.All(
            responses.Where(response => response.StatusCode is not HttpStatusCode.OK),
            response =>
            {
                Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
                Assert.Contains("\"type\":\"urn:ietf:params:acme:error:badNonce\"", response.Body, StringComparison.Ordinal);
            });
    }

    [Fact]
    public async Task Of_parallel_finalizations_of_one_ready_Order_exactly_one_reaches_the_Certification_Authority()
    {
        // RFC 8555 §7.4: the Order's version decides which finalization writes the intent; every
        // other one is answered with the Order as that one made it, or told it is no longer ready.
        AllAtOnce.RequireSqlServer();
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        int submissions = 0;
        harness.CertificationAuthorityClient.WhileSubmitting = _ =>
        {
            Interlocked.Increment(ref submissions);

            return Task.CompletedTask;
        };
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(cancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, cancellationToken, ("dns", DnsName));
        string finalizeUrl = RawJson.Text(order.Body, "finalize");
        using ECDsa key = CertificateSigningRequests.NewKey();
        string payload = CertificateSigningRequests.Payload(CertificateSigningRequests.WithoutSubject(key, DnsName));
        HttpContent[] requests = await SignedAsync(client, finalizeUrl, payload, cancellationToken);

        AcmeResponse[] responses = await AllAtOnce.RunAsync(
            AllAtOnce.Copies,
            copy => SendAsync(client, finalizeUrl, requests[copy], cancellationToken));

        AcmeResponse[] unexpected = [.. responses.Where(response => !IsFinalizationAnswer(response))];
        Assert.True(unexpected.Length == 0, Describe(unexpected, harness));
        Assert.Equal(1, submissions);
        Assert.Single(harness.AuditSink.Of(AuditEvents.CertificateIssued));
        Assert.Contains(responses, response => response.StatusCode is HttpStatusCode.OK);
    }

    /// <summary>
    /// What a finalization of a ready Order may be answered with when others race it: the Order as
    /// the one that wrote the intent made it, or the word that it is no longer ready.
    /// </summary>
    private static bool IsFinalizationAnswer(AcmeResponse response) => response.StatusCode switch
    {
        HttpStatusCode.OK => s_finalizedStatuses.Contains(RawJson.Text(response.Body, "status")),
        HttpStatusCode.Forbidden => response.Body.Contains("\"type\":\"urn:ietf:params:acme:error:orderNotReady\"", StringComparison.Ordinal),
        _ => false,
    };

    /// <summary>
    /// Every unexpected answer, with its problem document, and every Diagnostic Log entry that is an
    /// error or carries an exception: a race that fails once in many runs names its cause
    /// in the failure it is reported with.
    /// </summary>
    private static string Describe(AcmeResponse[] unexpected, AcmeServerHarness harness) =>
        string.Join(
            Environment.NewLine,
            [
                $"{unexpected.Length} unexpected answer(s):",
                .. unexpected.Select(response => $"{(int)response.StatusCode} Retry-After={response.Header("Retry-After") ?? "none"}: {response.Body}"),
                "Diagnostic Log, errors and every entry with an exception:",
                .. harness.Log.Entries
                    .Where(entry => entry.Level >= LogLevel.Error || entry.Exception is not null)
                    .Select(entry => $"{entry.Level} {entry.Category}: {entry.Message}{Environment.NewLine}{entry.Exception}"),
            ]);

    [Fact]
    public async Task Parallel_requests_to_attempt_one_pending_Challenge_queue_exactly_one_attempt()
    {
        // RFC 8555 §7.5.1: the client's POST only asks for the attempt. However many arrive at
        // once, each is answered with the one processing Challenge, and the Challenge is attempted
        // once.
        AllAtOnce.RequireSqlServer();
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(cancellationToken);
        AcmeResponse order = await client.NewOrderAsync($$"""{"identifiers":[{"type":"dns","value":"{{DnsName}}"}]}""", cancellationToken);
        string authorizationUrl = RawJson.Strings(order.Body, "authorizations").Single();
        AcmeResponse authorization = await client.PostAsync(authorizationUrl, "", cancellationToken);
        AcmeChallenge challenge = AcmeTestClient.ChallengeOf(authorization.Body, "http-01");
        client.PublishHttpResponse(harness, DnsName, challenge);
        HttpContent[] requests = await SignedAsync(client, challenge.Url, "{}", cancellationToken);

        AcmeResponse[] responses = await AllAtOnce.RunAsync(
            AllAtOnce.Copies,
            copy => SendAsync(client, challenge.Url, requests[copy], cancellationToken));
        ChallengeStatus[] queued = await ChallengeStatusesAsync(harness, cancellationToken);
        await harness.RunBackgroundCycleAsync(cancellationToken);

        Assert.All(responses, response =>
        {
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.Equal("processing", RawJson.Text(response.Body, "status"));
        });
        Assert.Single(queued, status => status is ChallengeStatus.Processing);
        Assert.All(queued, status => Assert.Contains(status, new[] { ChallengeStatus.Processing, ChallengeStatus.Pending }));
        Assert.Single(harness.OutboundHttpProbe.Requests);
        Assert.Contains(ChallengeStatus.Valid, await ChallengeStatusesAsync(harness, cancellationToken));
    }

    [Fact]
    public async Task Parallel_newAccount_requests_for_one_key_register_one_Account()
    {
        // RFC 8555 §7.3: one key, one Account. The unique index on the thumbprint decides, and
        // every request lands on the Account that won. Only the request that created it is
        // answered 201 and writes the AccountCreated Audit Event; every other one, whether it
        // found the Account when it looked or lost the race at the insert, is answered 200 as
        // for an existing Account (#826).
        AllAtOnce.RequireSqlServer();
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        HttpContent[] requests = await SignedAsync(client, AcmeTestClient.NewAccountUrl, """{"termsOfServiceAgreed":true}""", cancellationToken);

        AcmeResponse[] responses = await AllAtOnce.RunAsync(
            AllAtOnce.Copies,
            copy => SendAsync(client, AcmeTestClient.NewAccountUrl, requests[copy], cancellationToken));
        int accounts = await AccountsAsync(harness, client.Key.Thumbprint, cancellationToken);
        int created = responses.Count(response => response.StatusCode is HttpStatusCode.Created);
        int audited = harness.AuditSink.Of(AuditEvents.AccountCreated).Count;
        TestContext.Current.TestOutputHelper?.WriteLine(
            $"Responses: {string.Join(", ", responses.Select(response => (int)response.StatusCode))}; " +
            $"AccountCreated Audit Events: {audited}; Accounts: {accounts}.");

        Assert.Equal(1, accounts);
        Assert.Single(responses.Select(response => response.Location).Distinct());
        Assert.Equal(1, created);
        Assert.Equal(AllAtOnce.Copies - 1, responses.Count(response => response.StatusCode is HttpStatusCode.OK));
        Assert.Equal(1, audited);
    }

    [Fact]
    public async Task Of_Accounts_rolling_over_to_one_new_key_in_parallel_one_wins_and_the_others_are_told_who()
    {
        // RFC 8555 §7.3.5: a new key that is already another Account's is a 409 naming that
        // Account in Location. The unique index on the thumbprint decides which Account gets it.
        AllAtOnce.RequireSqlServer();
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        using var newKey = AcmeSigningKey.Es256();
        AcmeTestClient[] clients = [.. Enumerable.Range(0, AllAtOnce.Copies).Select(_ => new AcmeTestClient(harness))];

        try
        {
            var requests = new HttpContent[clients.Length];
            for (int copy = 0; copy < clients.Length; copy++)
            {
                AcmeTestClient client = clients[copy];
                await client.RegisterAsync(cancellationToken);
                JwsRequestBuilder inner = new(newKey)
                {
                    Url = AcmeTestClient.KeyChangeUrl,
                    JwkJson = newKey.Jwk,
                    Payload = $$"""{"account":"{{client.AccountUrl}}","oldKey":{{client.Key.Jwk}}}""",
                };
                requests[copy] = Signed(client, AcmeTestClient.KeyChangeUrl, inner.BuildJson(), await client.NewNonceAsync(cancellationToken));
            }

            AcmeResponse[] responses = await AllAtOnce.RunAsync(
                clients.Length,
                copy => SendAsync(clients[copy], AcmeTestClient.KeyChangeUrl, requests[copy], cancellationToken));

            int winner = Array.FindIndex(responses, response => response.StatusCode is HttpStatusCode.OK);
            Assert.Single(responses, response => response.StatusCode is HttpStatusCode.OK);
            Assert.All(
                responses.Where((_, copy) => copy != winner),
                response =>
                {
                    Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
                    Assert.Equal(clients[winner].AccountUrl, response.Location);
                });
            Assert.Equal(1, await AccountsAsync(harness, newKey.Thumbprint, cancellationToken));
            Assert.Single(harness.AuditSink.Of(AuditEvents.AccountKeyRolledOver));
        }
        finally
        {
            foreach (AcmeTestClient client in clients)
            {
                client.Dispose();
            }
        }
    }

    /// <summary>One copy of a request, signed by the client with the given nonce, ready to send.</summary>
    private static HttpContent Signed(AcmeTestClient client, string url, string payload, string nonce)
    {
        JwsRequestBuilder builder = new(client.Key)
        {
            Url = url,
            Payload = payload,
            Nonce = nonce,
        };

        if (client.AccountUrl is null)
        {
            builder.JwkJson = client.Key.Jwk;
        }
        else
        {
            builder.Kid = client.AccountUrl;
        }

        return builder.Build();
    }

    /// <summary><see cref="AllAtOnce.Copies"/> copies of a request, each with a nonce of its own.</summary>
    private static async Task<HttpContent[]> SignedAsync(AcmeTestClient client, string url, string payload, CancellationToken cancellationToken)
    {
        var requests = new HttpContent[AllAtOnce.Copies];

        for (int copy = 0; copy < requests.Length; copy++)
        {
            requests[copy] = Signed(client, url, payload, await client.NewNonceAsync(cancellationToken));
        }

        return requests;
    }

    private static async Task<AcmeResponse> SendAsync(AcmeTestClient client, string url, HttpContent request, CancellationToken cancellationToken)
    {
        HttpResponseMessage response = await client.Http.PostAsync(url, request, cancellationToken);

        return new AcmeResponse(response, await response.Content.ReadAsStringAsync(cancellationToken));
    }

    private static async Task<int> AccountsAsync(AcmeServerHarness harness, string thumbprint, CancellationToken cancellationToken)
    {
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();

        return await scope.ServiceProvider.GetRequiredService<AcmeDbContext>().Accounts
            .CountAsync(account => account.Thumbprint == thumbprint, cancellationToken);
    }

    /// <summary>The status of every Challenge, as stored: the harness's tests place one Order of one Identifier.</summary>
    private static async Task<ChallengeStatus[]> ChallengeStatusesAsync(AcmeServerHarness harness, CancellationToken cancellationToken)
    {
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();

        return [.. await scope.ServiceProvider.GetRequiredService<AcmeDbContext>().Challenges
            .AsNoTracking()
            .Select(challenge => challenge.Status)
            .ToListAsync(cancellationToken)];
    }
}
