using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// The certificate resource once the cached chain is gone (ADR 0022): the chain is a cache kept
/// for the period Acme:Retention:CertificateChainCache sets (the Order's lifetime by default), the Certification Authority is the authoritative store, and a client
/// that comes back for its certificate long after issuance still gets it, fetched back from the
/// CA by the request identifier the Issuance Record holds. The Certification Authority is faked
/// at the port.
/// </summary>
public sealed class CertificateRetrievalTests
{
    private const string DnsName = "www.example.test";
    private const string ConfigurationString = "ca.example.test\\CONTOSO-ISSUING-CA";

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    private static string Pem(X509Certificate2 certificate) => PemEncoding.WriteString("CERTIFICATE", certificate.RawData);

    /// <summary>Registers, orders and finalizes: the certificate URL, and the certificate the faked CA issued.</summary>
    private static async Task<(string CertificateUrl, X509Certificate2 Issued)> IssueAsync(
        AcmeServerHarness harness,
        AcmeTestClient client,
        CancellationToken cancellationToken)
    {
        await client.RegisterAsync(cancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, cancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();
        AcmeResponse finalized = await client.FinalizeAsync(order, CertificateSigningRequests.WithoutSubject(key, DnsName), cancellationToken);
        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);

        return (RawJson.Text(finalized.Body, "certificate"), harness.CertificationAuthorityClient.Issued[^1]);
    }

    /// <summary>Lets the Order's lifetime pass and runs the sweep that discards the cached chain.</summary>
    private static async Task<BackgroundCycleReport> ExpireCacheAsync(AcmeServerHarness harness, CancellationToken cancellationToken)
    {
        harness.Clock.Advance(TimeSpan.FromDays(7));

        return await harness.RunBackgroundCycleAsync(cancellationToken);
    }

    private static async Task<IssuanceRecord> RecordOfAsync(AcmeServerHarness harness, string certificateUrl, CancellationToken cancellationToken)
    {
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();

        return (await scope.ServiceProvider
            .GetRequiredService<IssuanceRecordStore>()
            .FindByIdAsync(certificateUrl[(certificateUrl.LastIndexOf('/') + 1)..], cancellationToken))!;
    }

    private static async Task<CachedChain?> CachedChainOfAsync(AcmeServerHarness harness, string certificateUrl, CancellationToken cancellationToken)
    {
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();

        return await scope.ServiceProvider
            .GetRequiredService<IssuanceRecordStore>()
            .FindCachedChainAsync(certificateUrl[(certificateUrl.LastIndexOf('/') + 1)..], cancellationToken);
    }

    [Fact]
    public async Task The_cached_chain_is_kept_for_the_Orders_lifetime_from_issuance_and_the_certificate_is_then_retrieved_from_the_CA_by_request_identifier()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Logging:LogLevel:Default", "Debug");
        using AcmeTestClient client = new(harness);
        (string certificateUrl, X509Certificate2 issued) = await IssueAsync(harness, client, TestContext.Current.CancellationToken);
        string cached = (await client.PostAsync(certificateUrl, "", TestContext.Current.CancellationToken)).Body;

        harness.Clock.Advance(TimeSpan.FromDays(7) - TimeSpan.FromSeconds(1));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        bool discardedEarly = harness.Log.Entries.Any(entry => entry.Message.StartsWith("Discarded", StringComparison.Ordinal));
        AcmeResponse stillCached = await client.PostAsync(certificateUrl, "", TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromSeconds(1));
        AcmeResponse untilTheSweep = await client.PostAsync(certificateUrl, "", TestContext.Current.CancellationToken);
        int retrievalsBeforeTheSweep = harness.CertificationAuthorityClient.Retrievals.Count;
        BackgroundCycleReport sweep = await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        CachedChain? cachedChain = await CachedChainOfAsync(harness, certificateUrl, TestContext.Current.CancellationToken);
        AcmeResponse posted = await client.PostAsync(certificateUrl, "", TestContext.Current.CancellationToken);
        HttpResponseMessage got = await client.Http.GetAsync(certificateUrl, TestContext.Current.CancellationToken);

        Assert.Equal(Pem(issued) + "\n" + Pem(harness.CertificationAuthorityClient.IssuingCertificate) + "\n", cached);
        Assert.Equal(cached, stillCached.Body);
        // The sweep is what discards the cache, not the read: until it has run, the chain is there and is served.
        Assert.Equal(cached, untilTheSweep.Body);
        Assert.Equal(0, retrievalsBeforeTheSweep);

        // A sweep that found nothing due says nothing.
        Assert.False(discardedEarly);
        Assert.True(sweep.Succeeded);
        Assert.Contains(sweep.Outcomes, outcome => outcome.Name == "Certificate cache expiry");
        Assert.Single(harness.Log.Entries, entry => entry.Message.StartsWith("Discarded 1 cached certificate chains", StringComparison.Ordinal));
        Assert.Null(cachedChain);
        Assert.Equal(HttpStatusCode.OK, posted.StatusCode);
        Assert.Equal("application/pem-certificate-chain", posted.ContentType);
        Assert.Equal(cached, posted.Body);
        Assert.Equal([AcmeTestClient.IndexLink], posted.Links);
        Assert.Equal(cached, await got.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        Assert.Equal("application/pem-certificate-chain", got.Content.Headers.ContentType?.MediaType);
        Assert.Equal(
            [(ConfigurationString, 4711), (ConfigurationString, 4711)],
            harness.CertificationAuthorityClient.Retrievals);
    }

    [Fact]
    public async Task A_retrieved_chain_is_not_cached_again()
    {
        // Re-caching on read would let old certificate URLs grow the database back to what the
        // sweep exists to keep it from (ADR 0021); the CA answers every later read.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        (string certificateUrl, _) = await IssueAsync(harness, client, TestContext.Current.CancellationToken);
        await ExpireCacheAsync(harness, TestContext.Current.CancellationToken);

        await client.PostAsync(certificateUrl, "", TestContext.Current.CancellationToken);

        Assert.Null(await CachedChainOfAsync(harness, certificateUrl, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Another_Account_is_refused_before_the_CA_is_asked()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using AcmeTestClient other = new(harness);
        (string certificateUrl, _) = await IssueAsync(harness, client, TestContext.Current.CancellationToken);
        await other.RegisterAsync(TestContext.Current.CancellationToken);
        await ExpireCacheAsync(harness, TestContext.Current.CancellationToken);

        AcmeResponse refused = await other.PostAsync(certificateUrl, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Empty(harness.CertificationAuthorityClient.Retrievals);
    }

    [Fact]
    public async Task An_unreachable_CA_answers_503_with_a_retry_hint_and_the_certificate_is_served_once_it_is_back()
    {
        // Transient (ADR 0022): the record stands, nothing is marked, and the next read after the
        // CA is back succeeds.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        (string certificateUrl, X509Certificate2 issued) = await IssueAsync(harness, client, TestContext.Current.CancellationToken);
        await ExpireCacheAsync(harness, TestContext.Current.CancellationToken);
        harness.CertificationAuthorityClient.RetrieveFailure = new CertificationAuthorityUnreachableException("The RPC server is unavailable. 0x800706BA");

        AcmeResponse unavailable = await client.PostAsync(certificateUrl, "", TestContext.Current.CancellationToken);
        HttpResponseMessage unavailableByGet = await client.Http.GetAsync(certificateUrl, TestContext.Current.CancellationToken);
        harness.CertificationAuthorityClient.RetrieveFailure = null;
        AcmeResponse served = await client.PostAsync(certificateUrl, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, unavailable.StatusCode);
        Assert.Equal("application/problem+json", unavailable.ContentType);
        Assert.Equal("60", unavailable.Header("Retry-After"));
        Assert.NotNull(unavailable.ReplayNonce);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:serverInternal","detail":"The Certification Authority CONTOSO-ISSUING-CA could not be reached to retrieve this certificate. The ACME Server no longer holds a copy of its own. An administrator of this ACME Server can see the cause in its Readiness Report and Diagnostic Log. Retry after 60 seconds.","status":503}""",
            unavailable.Body);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, unavailableByGet.StatusCode);
        Assert.Equal(unavailable.Body, await unavailableByGet.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        Assert.Equal(HttpStatusCode.OK, served.StatusCode);
        Assert.StartsWith(Pem(issued), served.Body);

        // One Warning per failed read, with the transport's own words, for the administrator.
        IReadOnlyList<LogCaptureEntry> failures = [.. harness.Log.Entries.Where(entry => entry.Message.Contains(
            $"Retrieving certificate {issued.SerialNumber} (request 4711) from Certification Authority CONTOSO-ISSUING-CA failed.",
            StringComparison.Ordinal))];
        Assert.Equal(2, failures.Count);
        Assert.All(failures, failure => Assert.Equal(LogLevel.Warning, failure.Level));
        Assert.All(failures, failure => Assert.Contains("0x800706BA", failure.Exception, StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_retrieval_failing_for_any_other_reason_than_the_transport_is_a_500_with_a_correlation_identifier()
    {
        // A misconfigured identity does not pass with time, so the client is not told to wait; the
        // global handler answers it without the exception's text (ADR 0061).
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        (string certificateUrl, _) = await IssueAsync(harness, client, TestContext.Current.CancellationToken);
        await ExpireCacheAsync(harness, TestContext.Current.CancellationToken);
        harness.CertificationAuthorityClient.RetrieveFailure = new InvalidOperationException("secret detail of the failure");

        AcmeResponse failed = await client.PostAsync(certificateUrl, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.InternalServerError, failed.StatusCode);
        Assert.Null(failed.Header("Retry-After"));
        Assert.Equal("application/problem+json", failed.ContentType);
        Assert.Contains("\"type\":\"urn:ietf:params:acme:error:serverInternal\"", failed.Body);
        Assert.DoesNotContain("secret detail", failed.Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_request_row_the_CA_has_deleted_answers_404()
    {
        // Permanent (ADR 0022): certutil -deleterow against expired requests is routine
        // housekeeping, and nothing anywhere holds the certificate any more.
        using AcmeServerHarness harness = Harness().WithSetting("Logging:LogLevel:Default", "Information");
        using AcmeTestClient client = new(harness);
        (string certificateUrl, _) = await IssueAsync(harness, client, TestContext.Current.CancellationToken);
        await ExpireCacheAsync(harness, TestContext.Current.CancellationToken);
        harness.CertificationAuthorityClient.DeletedRequests.Add(4711);

        AcmeResponse posted = await client.PostAsync(certificateUrl, "", TestContext.Current.CancellationToken);
        HttpResponseMessage got = await client.Http.GetAsync(certificateUrl, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, posted.StatusCode);
        Assert.Equal("application/problem+json", posted.ContentType);
        Assert.Null(posted.Header("Retry-After"));
        Assert.Equal(
            $$"""{"type":"https://docs.tamemycerts.com/acme-server/problems/resourceNotFound","detail":"The certificate at '{{certificateUrl}}' is no longer held anywhere: the ACME Server keeps a copy only for a period after issuance that its administrators set, and Certification Authority CONTOSO-ISSUING-CA no longer holds it. Place a new Order.","status":404}""",
            posted.Body);
        Assert.Equal(HttpStatusCode.NotFound, got.StatusCode);
        Assert.Equal(posted.Body, await got.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        Assert.Equal(2, harness.Log.Entries.Count(entry => entry.Message.StartsWith(
            "Certification Authority CONTOSO-ISSUING-CA no longer holds an issued certificate under request 4711",
            StringComparison.Ordinal)));
    }

    [Fact]
    public async Task A_certificate_the_CA_hands_back_under_that_request_which_is_not_the_one_issued_is_not_served()
    {
        // The leaf is byte-identical or nothing is delivered (ADR 0014's principle applied to
        // retrieval): the thumbprint on the Issuance Record is what the CA's answer is held to.
        using AcmeServerHarness harness = Harness().WithSetting("Logging:LogLevel:Default", "Information");
        using AcmeTestClient client = new(harness);
        (string certificateUrl, _) = await IssueAsync(harness, client, TestContext.Current.CancellationToken);
        await ExpireCacheAsync(harness, TestContext.Current.CancellationToken);
        harness.CertificationAuthorityClient.RetrievesAnotherCertificate = true;

        AcmeResponse refused = await client.PostAsync(certificateUrl, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.InternalServerError, refused.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:serverInternal","detail":"The certificate Certification Authority CONTOSO-ISSUING-CA holds for this one is not the one this ACME Server issued, so it is not delivered. An administrator of this ACME Server can see the cause in its Readiness Report and Diagnostic Log.","status":500}""",
            refused.Body);

        // One failure, one line: the Error where it was found, and no second line for the answer.
        LogCaptureEntry mismatch = Assert.Single(harness.Log.Entries, entry => entry.Message.Contains("but the Issuance Record says", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Error, mismatch.Level);
        Assert.StartsWith("Certification Authority CONTOSO-ISSUING-CA holds certificate ", mismatch.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(harness.Log.Entries, entry => entry.Message.Contains("was answered 500", StringComparison.Ordinal));

        // A Certification Authority answering for another request is the administrator's to fix (ADR 0009).
        TameMyCerts.Acme.Domain.Administration.AdminEvent differs = Assert.Single(
            harness.AdminEventSink.Of(TameMyCerts.Acme.Domain.Administration.AdminEvents.CertificationAuthorityHeldCertificateDiffers));
        Assert.Equal("CertificationAuthorityHeldCertificateDiffers/CONTOSO-ISSUING-CA/AcmeWebServer", differs.Condition);
        Assert.Equal("4711", differs.Field(TameMyCerts.Acme.Domain.Administration.AdminFieldNames.RequestId));
        Assert.StartsWith("The Certification Authority holds certificate ", differs.Field(TameMyCerts.Acme.Domain.Administration.AdminFieldNames.Detail), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_chain_rebuilt_after_a_CA_renewal_is_served_as_it_comes_with_the_leaf_byte_identical()
    {
        // ADR 0022: CR_OUT_CHAIN builds the chain at retrieval time, so a certificate fetched
        // after the Certification Authority renewed its certificate comes back under the fresher
        // one. Expected, and not worked around: pinning the original chain would mean storing it
        // forever.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        (string certificateUrl, X509Certificate2 issued) = await IssueAsync(harness, client, TestContext.Current.CancellationToken);
        string original = (await client.PostAsync(certificateUrl, "", TestContext.Current.CancellationToken)).Body;
        await ExpireCacheAsync(harness, TestContext.Current.CancellationToken);
        X509Certificate2 renewed = harness.CertificationAuthorityClient.RenewIssuingCertificate();

        AcmeResponse served = await client.PostAsync(certificateUrl, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, served.StatusCode);
        Assert.Equal(Pem(issued) + "\n" + Pem(renewed) + "\n", served.Body);
        Assert.NotEqual(original, served.Body);
        Assert.StartsWith(Pem(issued) + "\n", original);
    }

    [Fact]
    public async Task Retrieval_from_the_CA_is_rate_limited_per_address_while_the_cached_path_is_not()
    {
        // ADR 0022: old certificate URLs must not amplify load onto the CA. The cached path costs
        // the database one read and is not limited; the CA path is, per client address (ADR 0025).
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:CertificateRetrieval:PermitLimit", "1");
        using AcmeTestClient client = new(harness);
        (string certificateUrl, X509Certificate2 issued) = await IssueAsync(harness, client, TestContext.Current.CancellationToken);

        for (int read = 0; read < 3; read++)
        {
            Assert.Equal(HttpStatusCode.OK, (await client.PostAsync(certificateUrl, "", TestContext.Current.CancellationToken)).StatusCode);
        }

        await ExpireCacheAsync(harness, TestContext.Current.CancellationToken);
        AcmeResponse first = await client.PostAsync(certificateUrl, "", TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromSeconds(17));
        AcmeResponse second = await client.PostAsync(certificateUrl, "", TestContext.Current.CancellationToken);
        HttpResponseMessage third = await client.Http.GetAsync(certificateUrl, TestContext.Current.CancellationToken);
        harness.RemoteIpAddress = IPAddress.Parse("203.0.113.11");
        AcmeResponse otherAddress = await client.PostAsync(certificateUrl, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        Assert.StartsWith(Pem(issued), first.Body);
        Assert.Equal(HttpStatusCode.TooManyRequests, second.StatusCode);
        Assert.Equal("application/problem+json", second.ContentType);
        Assert.Equal("43", second.Header("Retry-After"));
        // Unlike a limit that refuses before a nonce was consumed, this one answers
        // with a nonce: a POST-as-GET client needs one to retry after the wait.
        Assert.NotNull(second.ReplayNonce);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:rateLimited","detail":"Too many requests from this address; retry after 43 seconds. This limit applies per ACME Server node.","status":429}""",
            second.Body);
        Assert.Equal(HttpStatusCode.TooManyRequests, third.StatusCode);
        Assert.Equal(HttpStatusCode.OK, otherAddress.StatusCode);
        Assert.Equal(2, harness.CertificationAuthorityClient.Retrievals.Count);
    }

    [Fact]
    public async Task The_off_switch_lifts_the_retrieval_limit_too()
    {
        using AcmeServerHarness harness = Harness()
            .WithSetting("Acme:RateLimiting:Enabled", "false")
            .WithSetting("Acme:RateLimiting:CertificateRetrieval:PermitLimit", "1");
        using AcmeTestClient client = new(harness);
        (string certificateUrl, _) = await IssueAsync(harness, client, TestContext.Current.CancellationToken);
        await ExpireCacheAsync(harness, TestContext.Current.CancellationToken);

        for (int read = 0; read < 3; read++)
        {
            Assert.Equal(HttpStatusCode.OK, (await client.PostAsync(certificateUrl, "", TestContext.Current.CancellationToken)).StatusCode);
        }

        Assert.Equal(3, harness.CertificationAuthorityClient.Retrievals.Count);
    }

    [Fact]
    public async Task The_sweep_discards_every_expired_cache_it_finds_and_leaves_the_rest()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient early = new(harness);
        using AcmeTestClient late = new(harness);
        (string earlyUrl, _) = await IssueAsync(harness, early, TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromDays(1));
        (string lateUrl, _) = await IssueAsync(harness, late, TestContext.Current.CancellationToken);

        harness.Clock.Advance(TimeSpan.FromDays(6));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        CachedChain? earlyChain = await CachedChainOfAsync(harness, earlyUrl, TestContext.Current.CancellationToken);
        CachedChain? lateChain = await CachedChainOfAsync(harness, lateUrl, TestContext.Current.CancellationToken);

        Assert.Null(earlyChain);
        Assert.Equal(new DateTime(2026, 3, 9, 12, 0, 0, DateTimeKind.Utc), lateChain?.CachedUntilUtc);
    }

    [Fact]
    public async Task A_certificate_issued_after_a_change_is_cached_for_the_new_lifetime_and_an_earlier_one_keeps_its_due_time()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient early = new(harness);
        using AcmeTestClient late = new(harness);
        (string earlyUrl, _) = await IssueAsync(harness, early, TestContext.Current.CancellationToken);

        harness.ReloadConfiguration("Acme:Retention:CertificateChainCache", "30.00:00:00");
        (string lateUrl, _) = await IssueAsync(harness, late, TestContext.Current.CancellationToken);
        IssuanceRecord earlyRecord = await RecordOfAsync(harness, earlyUrl, TestContext.Current.CancellationToken);
        IssuanceRecord lateRecord = await RecordOfAsync(harness, lateUrl, TestContext.Current.CancellationToken);
        CachedChain? earlyChain = await CachedChainOfAsync(harness, earlyUrl, TestContext.Current.CancellationToken);
        CachedChain? lateChain = await CachedChainOfAsync(harness, lateUrl, TestContext.Current.CancellationToken);

        Assert.Equal(earlyRecord.IssuedAtUtc.AddDays(7), earlyChain?.CachedUntilUtc);
        Assert.Equal(lateRecord.IssuedAtUtc.AddDays(30), lateChain?.CachedUntilUtc);
    }

    [Fact]
    public async Task A_lowered_lifetime_does_not_delete_a_chain_before_the_due_time_it_was_issued_with()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:Retention:CertificateChainCache", "30.00:00:00");
        using AcmeTestClient client = new(harness);
        (string certificateUrl, _) = await IssueAsync(harness, client, TestContext.Current.CancellationToken);

        harness.ReloadConfiguration("Acme:Retention:CertificateChainCache", "7.00:00:00");
        harness.Clock.Advance(TimeSpan.FromDays(10));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        Assert.NotNull(await CachedChainOfAsync(harness, certificateUrl, TestContext.Current.CancellationToken));
    }
}
