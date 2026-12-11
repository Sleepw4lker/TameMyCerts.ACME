using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// The certificate resource while the cache holds the chain (ADR 0022): the Issuance Record keeps
/// the certificate and the thumbprints of the Chain Certificates the Certification Authority
/// returned with it, each Chain Certificate is stored once, and a download delivers exactly the
/// chain that was delivered at issuance, whatever the Certification Authorities have renewed
/// since. The Certification Authority is faked at the port.
/// </summary>
public sealed class ChainCertificateTests
{
    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    private static string Pem(params X509Certificate2[] chain) =>
        string.Concat(chain.Select(certificate => PemEncoding.WriteString("CERTIFICATE", certificate.RawData) + "\n"));

    private static async Task<(string CertificateUrl, X509Certificate2 Issued)> IssueAsync(
        AcmeServerHarness harness,
        AcmeTestClient client,
        string dnsName,
        CancellationToken cancellationToken)
    {
        if (client.AccountUrl is null)
        {
            await client.RegisterAsync(cancellationToken);
        }

        AcmeResponse finalized = await FinalizeAsync(harness, client, await client.MakeReadyAsync(harness, cancellationToken, ("dns", dnsName)), dnsName, cancellationToken);
        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);

        return (RawJson.Text(finalized.Body, "certificate"), harness.CertificationAuthorityClient.Issued[^1]);
    }

    private static async Task<AcmeResponse> FinalizeAsync(
        AcmeServerHarness harness,
        AcmeTestClient client,
        AcmeResponse order,
        string dnsName,
        CancellationToken cancellationToken)
    {
        using ECDsa key = CertificateSigningRequests.NewKey();

        return await client.FinalizeAsync(order, CertificateSigningRequests.WithoutSubject(key, dnsName), cancellationToken);
    }

    private static async Task<string> DownloadAsync(AcmeTestClient client, string certificateUrl, CancellationToken cancellationToken)
    {
        AcmeResponse response = await client.PostAsync(certificateUrl, "", cancellationToken);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        return response.Body;
    }

    private static async Task<IReadOnlyList<string>> StoredChainCertificatesAsync(AcmeServerHarness harness, CancellationToken cancellationToken)
    {
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();

        List<byte[]> thumbprints = await scope.ServiceProvider.GetRequiredService<AcmeDbContext>().ChainCertificates
            .Select(chainCertificate => chainCertificate.Thumbprint)
            .ToListAsync(cancellationToken);

        return [.. thumbprints.Select(Convert.ToHexString).Order()];
    }

    private static IReadOnlyList<string> ThumbprintsOf(params X509Certificate2[] certificates) =>
        [.. certificates.Select(certificate => Convert.ToHexString(SHA256.HashData(certificate.RawData))).Order()];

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
    public async Task In_a_two_tier_PKI_the_cached_chain_is_the_certificate_and_its_issuing_CA_and_the_issuing_CA_is_stored_once()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        (string firstUrl, X509Certificate2 first) = await IssueAsync(harness, client, "one.example.test", TestContext.Current.CancellationToken);
        (string secondUrl, X509Certificate2 second) = await IssueAsync(harness, client, "two.example.test", TestContext.Current.CancellationToken);
        X509Certificate2 issuing = harness.CertificationAuthorityClient.IssuingCertificate;

        string firstChain = await DownloadAsync(client, firstUrl, TestContext.Current.CancellationToken);
        string secondChain = await DownloadAsync(client, secondUrl, TestContext.Current.CancellationToken);
        CachedChain? cachedChain = await CachedChainOfAsync(harness, firstUrl, TestContext.Current.CancellationToken);

        Assert.Equal(Pem(first, issuing), firstChain);
        Assert.Equal(Pem(second, issuing), secondChain);
        Assert.Equal(first.RawData, cachedChain?.Certificate);
        Assert.Equal(SHA256.HashData(issuing.RawData), cachedChain?.ChainCertificateThumbprints);
        Assert.Equal(ThumbprintsOf(issuing), await StoredChainCertificatesAsync(harness, TestContext.Current.CancellationToken));
        Assert.Empty(harness.CertificationAuthorityClient.Retrievals);
    }

    [Fact]
    public async Task In_a_three_tier_PKI_the_cached_chain_carries_both_CAs_issuing_CA_first()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        harness.CertificationAuthorityClient.AddPolicyCertificationAuthority();
        (string certificateUrl, X509Certificate2 issued) = await IssueAsync(harness, client, "www.example.test", TestContext.Current.CancellationToken);
        X509Certificate2 issuing = harness.CertificationAuthorityClient.IssuingCertificate;
        X509Certificate2 policy = harness.CertificationAuthorityClient.PolicyCertificate!;

        string chain = await DownloadAsync(client, certificateUrl, TestContext.Current.CancellationToken);
        CachedChain? cachedChain = await CachedChainOfAsync(harness, certificateUrl, TestContext.Current.CancellationToken);

        Assert.Equal(Pem(issued, issuing, policy), chain);
        Assert.Equal([.. SHA256.HashData(issuing.RawData), .. SHA256.HashData(policy.RawData)], cachedChain!.ChainCertificateThumbprints);
        Assert.Equal(ThumbprintsOf(issuing, policy), await StoredChainCertificatesAsync(harness, TestContext.Current.CancellationToken));
        Assert.Empty(harness.CertificationAuthorityClient.Retrievals);
    }

    [Fact]
    public async Task In_a_single_tier_PKI_the_chain_is_the_certificate_and_the_root_from_the_cache_and_from_the_CA_after_the_cache_expired()
    {
        // A root issuing directly: finalize caches the root as the one Chain Certificate, a
        // download while the cache holds it delivers it, and so does one that asks the CA again.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        harness.CertificationAuthorityClient.IssuesFromRoot = true;
        (string certificateUrl, X509Certificate2 issued) = await IssueAsync(harness, client, "www.example.test", TestContext.Current.CancellationToken);
        X509Certificate2 root = harness.CertificationAuthorityClient.RootCertificate;

        string cached = await DownloadAsync(client, certificateUrl, TestContext.Current.CancellationToken);
        CachedChain? cachedChain = await CachedChainOfAsync(harness, certificateUrl, TestContext.Current.CancellationToken);
        int retrievalsWhileCached = harness.CertificationAuthorityClient.Retrievals.Count;
        harness.Clock.Advance(TimeSpan.FromDays(7));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        string retrieved = await DownloadAsync(client, certificateUrl, TestContext.Current.CancellationToken);

        Assert.Equal(Pem(issued, root), cached);
        Assert.Equal(SHA256.HashData(root.RawData), cachedChain?.ChainCertificateThumbprints);
        Assert.Equal(ThumbprintsOf(root), await StoredChainCertificatesAsync(harness, TestContext.Current.CancellationToken));
        Assert.Equal(0, retrievalsWhileCached);
        Assert.Equal(Pem(issued, root), retrieved);
        Assert.Equal([("ca.example.test\\CONTOSO-ISSUING-CA", 4711)], harness.CertificationAuthorityClient.Retrievals);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task After_the_issuing_CA_renews_each_certificate_is_delivered_with_the_Chain_Certificate_it_was_issued_with(bool newKey)
    {
        // With the same key, the certificates from before and after the renewal name both CA
        // certificates by key identifier; only what the CA returned at issuance tells them apart.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        (string beforeUrl, X509Certificate2 before) = await IssueAsync(harness, client, "before.example.test", TestContext.Current.CancellationToken);
        X509Certificate2 original = harness.CertificationAuthorityClient.IssuingCertificate;
        X509Certificate2 renewed = harness.CertificationAuthorityClient.RenewIssuingCertificate(newKey);
        (string afterUrl, X509Certificate2 after) = await IssueAsync(harness, client, "after.example.test", TestContext.Current.CancellationToken);

        string beforeChain = await DownloadAsync(client, beforeUrl, TestContext.Current.CancellationToken);
        string afterChain = await DownloadAsync(client, afterUrl, TestContext.Current.CancellationToken);

        Assert.Equal(Pem(before, original), beforeChain);
        Assert.Equal(Pem(after, renewed), afterChain);
        Assert.Equal(ThumbprintsOf(original, renewed), await StoredChainCertificatesAsync(harness, TestContext.Current.CancellationToken));
        Assert.Empty(harness.CertificationAuthorityClient.Retrievals);
    }

    [Fact]
    public async Task After_a_CA_above_the_issuing_CA_renews_with_the_same_key_each_certificate_is_delivered_with_the_Chain_Certificates_it_was_issued_with()
    {
        // The issuing CA's certificate is unchanged and verifies under both certificates of the CA
        // above it: a link from it to "its issuer" would point at one of them for every
        // certificate, which is why the order is held per Issuance Record.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        harness.CertificationAuthorityClient.AddPolicyCertificationAuthority();
        (string beforeUrl, X509Certificate2 before) = await IssueAsync(harness, client, "before.example.test", TestContext.Current.CancellationToken);
        X509Certificate2 issuing = harness.CertificationAuthorityClient.IssuingCertificate;
        X509Certificate2 original = harness.CertificationAuthorityClient.PolicyCertificate!;
        X509Certificate2 renewed = harness.CertificationAuthorityClient.RenewPolicyCertificate();
        (string afterUrl, X509Certificate2 after) = await IssueAsync(harness, client, "after.example.test", TestContext.Current.CancellationToken);

        string beforeChain = await DownloadAsync(client, beforeUrl, TestContext.Current.CancellationToken);
        string afterChain = await DownloadAsync(client, afterUrl, TestContext.Current.CancellationToken);

        Assert.Equal(Pem(before, issuing, original), beforeChain);
        Assert.Equal(Pem(after, issuing, renewed), afterChain);
        Assert.Equal(ThumbprintsOf(issuing, original, renewed), await StoredChainCertificatesAsync(harness, TestContext.Current.CancellationToken));
        Assert.Empty(harness.CertificationAuthorityClient.Retrievals);
    }

    [Fact]
    public async Task A_missing_Chain_Certificate_sends_the_download_to_the_CA_as_an_expired_cache_does()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        (string certificateUrl, X509Certificate2 issued) = await IssueAsync(harness, client, "www.example.test", TestContext.Current.CancellationToken);
        await using (AsyncServiceScope scope = harness.Services.CreateAsyncScope())
        {
            await scope.ServiceProvider.GetRequiredService<AcmeDbContext>().ChainCertificates.ExecuteDeleteAsync(TestContext.Current.CancellationToken);
        }

        string chain = await DownloadAsync(client, certificateUrl, TestContext.Current.CancellationToken);
        CachedChain? cachedChain = await CachedChainOfAsync(harness, certificateUrl, TestContext.Current.CancellationToken);

        Assert.Equal(Pem(issued, harness.CertificationAuthorityClient.IssuingCertificate), chain);
        Assert.Equal([("ca.example.test\\CONTOSO-ISSUING-CA", 4711)], harness.CertificationAuthorityClient.Retrievals);
        Assert.NotNull(cachedChain);
    }

    [Fact]
    public async Task A_Chain_Certificate_that_cannot_be_stored_costs_neither_the_Issuance_Record_nor_the_certificate()
    {
        // The certificate exists at the CA once it has issued it. A failure storing a Chain
        // Certificate is logged, the Order goes valid with its Issuance Record, and the download
        // asks the CA, as it does for a Chain Certificate that is missing.
        ChainCertificateInsert insert = new() { Before = () => throw new DbUpdateException("The disk is full.") };
        using AcmeServerHarness harness = Harness().WithDatabaseInterceptor(insert);
        using AcmeTestClient client = new(harness);
        (string certificateUrl, X509Certificate2 issued) = await IssueAsync(harness, client, "www.example.test", TestContext.Current.CancellationToken);

        string chain = await DownloadAsync(client, certificateUrl, TestContext.Current.CancellationToken);
        CachedChain? cachedChain = await CachedChainOfAsync(harness, certificateUrl, TestContext.Current.CancellationToken);

        Assert.Equal(issued.RawData, cachedChain?.Certificate);
        Assert.Empty(await StoredChainCertificatesAsync(harness, TestContext.Current.CancellationToken));
        Assert.Equal(Pem(issued, harness.CertificationAuthorityClient.IssuingCertificate), chain);
        Assert.Single(harness.CertificationAuthorityClient.Retrievals);
        Assert.Contains(
            harness.Log.Entries,
            entry => entry.Level is LogLevel.Warning
                && entry.Message.Contains($"A Chain Certificate of certificate {issued.SerialNumber} (request 4711)", StringComparison.Ordinal)
                && entry.Exception!.Contains("The disk is full.", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Two_finalizations_storing_the_same_Chain_Certificate_at_once_both_save_their_Issuance_Records()
    {
        // In a farm (ADR 0025) two nodes find the same Chain Certificate absent and both insert
        // it. The second Order is finalized from inside the first one's insert, after its check
        // and before its statement, so the first one's insert meets the second one's row.
        ChainCertificateInsert insert = new();
        using AcmeServerHarness harness = Harness().WithDatabaseInterceptor(insert);
        using AcmeTestClient first = new(harness);
        using AcmeTestClient second = new(harness);
        await first.RegisterAsync(TestContext.Current.CancellationToken);
        await second.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse firstOrder = await first.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", "one.example.test"));
        AcmeResponse secondOrder = await second.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", "two.example.test"));
        AcmeResponse? secondFinalized = null;
        insert.Before = async () => secondFinalized = await FinalizeAsync(harness, second, secondOrder, "two.example.test", TestContext.Current.CancellationToken);

        AcmeResponse firstFinalized = await FinalizeAsync(harness, first, firstOrder, "one.example.test", TestContext.Current.CancellationToken);
        string firstChain = await DownloadAsync(first, RawJson.Text(firstFinalized.Body, "certificate"), TestContext.Current.CancellationToken);
        string secondChain = await DownloadAsync(second, RawJson.Text(secondFinalized!.Body, "certificate"), TestContext.Current.CancellationToken);
        X509Certificate2 issuing = harness.CertificationAuthorityClient.IssuingCertificate;

        Assert.Equal(HttpStatusCode.OK, firstFinalized.StatusCode);
        Assert.Equal(HttpStatusCode.OK, secondFinalized.StatusCode);
        Assert.Equal(2, insert.Inserts);
        Assert.EndsWith(Pem(issuing), firstChain);
        Assert.EndsWith(Pem(issuing), secondChain);
        Assert.Equal(ThumbprintsOf(issuing), await StoredChainCertificatesAsync(harness, TestContext.Current.CancellationToken));
        Assert.Empty(harness.CertificationAuthorityClient.Retrievals);
        Assert.DoesNotContain(harness.Log.Entries, entry => entry.Message.Contains("could not be stored", StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_sweep_discards_the_cache_and_leaves_the_Chain_Certificates_in_place()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        (string certificateUrl, _) = await IssueAsync(harness, client, "www.example.test", TestContext.Current.CancellationToken);

        harness.Clock.Advance(TimeSpan.FromDays(7));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        CachedChain? cachedChain = await CachedChainOfAsync(harness, certificateUrl, TestContext.Current.CancellationToken);
        IssuanceRecord record = await RecordOfAsync(harness, certificateUrl, TestContext.Current.CancellationToken);

        Assert.Null(cachedChain);
        Assert.Equal(certificateUrl[(certificateUrl.LastIndexOf('/') + 1)..], record.Id);
        Assert.Equal(
            ThumbprintsOf(harness.CertificationAuthorityClient.IssuingCertificate),
            await StoredChainCertificatesAsync(harness, TestContext.Current.CancellationToken));
    }

    /// <summary>
    /// Runs a step just before the first insert of a Chain Certificate executes, after the store
    /// has checked it absent: where another node's insert, or a failure, would land.
    /// </summary>
    private sealed class ChainCertificateInsert : SaveChangesInterceptor
    {
        public Func<Task>? Before { get; set; }

        public int Inserts { get; private set; }

        public override async ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default)
        {
            if (eventData.Context!.ChangeTracker.Entries<ChainCertificate>().Any(entry => entry.State is EntityState.Added))
            {
                Inserts++;
                Func<Task>? step = Before;
                Before = null;

                if (step is not null)
                {
                    await step();
                }
            }

            return result;
        }
    }
}
