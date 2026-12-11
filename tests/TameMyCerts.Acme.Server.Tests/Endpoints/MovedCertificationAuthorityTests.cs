using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Issuance;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// A Certification Authority moved to another host, as an AD CS migration moves it: same name, same
/// key, its database restored at the new host. The certificates it issued before the move are
/// revoked and downloaded there, found by the name on their Issuance Record, and the address stored
/// at issuance is the one used only when ADCS lists no Certification Authority of that name
/// (ADR 0022). The Certification Authority is faked at the port.
/// </summary>
public sealed class MovedCertificationAuthorityTests
{
    private const string CertificationAuthorityName = "CONTOSO-ISSUING-CA";
    private const string DnsName = "www.example.test";
    private const string StoredConfigurationString = "ca.example.test\\CONTOSO-ISSUING-CA";
    private const string NewConfigurationString = "ca2.example.test\\CONTOSO-ISSUING-CA";
    private const string RevokeCertUrl = AcmeServerHarness.BaseUrl + "/acme/revoke-cert";

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness()
            .WithSetting("Logging:LogLevel:" + typeof(IssuingCertificationAuthorityAddress).FullName, "Information")
            .WithCertificationAuthority(CertificationAuthorityName, new CertificateTemplateSpec("AcmeWebServer"));

    private static string Payload(X509Certificate2 certificate) =>
        $$"""{"certificate":"{{Base64Url.EncodeToString(certificate.RawData)}}"}""";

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

    /// <summary>Lets the Order's lifetime pass and runs the sweep, so that a download has to ask the Certification Authority.</summary>
    private static async Task ExpireCacheAsync(AcmeServerHarness harness, CancellationToken cancellationToken)
    {
        harness.Clock.Advance(TimeSpan.FromDays(7));
        await harness.RunBackgroundCycleAsync(cancellationToken);
    }

    private static async Task<IssuanceRecord> RecordOfAsync(AcmeServerHarness harness, string certificateUrl, CancellationToken cancellationToken)
    {
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();

        return (await scope.ServiceProvider
            .GetRequiredService<IssuanceRecordStore>()
            .FindByIdAsync(certificateUrl[(certificateUrl.LastIndexOf('/') + 1)..], cancellationToken))!;
    }

    private static IReadOnlyList<LogCaptureEntry> MovedEntries(AcmeServerHarness harness) =>
        [.. harness.Log.Entries.Where(entry => entry.Message.Contains("is now listed at", StringComparison.Ordinal))];

    [Fact]
    public async Task A_certificate_issued_before_its_CA_moved_is_downloaded_from_the_new_host()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        (string certificateUrl, X509Certificate2 issued) = await IssueAsync(harness, client, TestContext.Current.CancellationToken);
        await ExpireCacheAsync(harness, TestContext.Current.CancellationToken);
        harness.CertificationAuthorityClient.MoveCertificationAuthority(CertificationAuthorityName, NewConfigurationString);

        AcmeResponse posted = await client.PostAsync(certificateUrl, "", TestContext.Current.CancellationToken);
        IssuanceRecord record = await RecordOfAsync(harness, certificateUrl, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, posted.StatusCode);
        Assert.StartsWith(PemEncoding.WriteString("CERTIFICATE", issued.RawData), posted.Body);
        Assert.Equal([(NewConfigurationString, 4711)], harness.CertificationAuthorityClient.Retrievals);
        // Kept as it was issued: the lookup is made at every call, never written back.
        Assert.Equal(StoredConfigurationString, record.ConfigurationString);
        LogCaptureEntry moved = Assert.Single(MovedEntries(harness));
        Assert.Equal(LogLevel.Information, moved.Level);
        Assert.Contains(StoredConfigurationString, moved.Message, StringComparison.Ordinal);
        Assert.Contains(NewConfigurationString, moved.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_certificate_issued_before_its_CA_moved_is_revoked_at_the_new_host()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        (string certificateUrl, X509Certificate2 issued) = await IssueAsync(harness, client, TestContext.Current.CancellationToken);
        harness.CertificationAuthorityClient.MoveCertificationAuthority(CertificationAuthorityName, NewConfigurationString);

        AcmeResponse revoked = await client.PostAsync(RevokeCertUrl, Payload(issued), TestContext.Current.CancellationToken);
        IssuanceRecord record = await RecordOfAsync(harness, certificateUrl, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
        Assert.Equal(
            [(NewConfigurationString, issued.SerialNumber, RevocationReason.Unspecified)],
            harness.CertificationAuthorityClient.Revocations);
        Assert.True(record.IsRevoked);
        Assert.Equal(StoredConfigurationString, record.ConfigurationString);
        Assert.Single(MovedEntries(harness));
    }

    [Fact]
    public async Task A_CA_that_has_not_moved_is_asked_at_the_stored_address_and_nothing_is_logged()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        (string certificateUrl, X509Certificate2 issued) = await IssueAsync(harness, client, TestContext.Current.CancellationToken);
        await ExpireCacheAsync(harness, TestContext.Current.CancellationToken);

        AcmeResponse posted = await client.PostAsync(certificateUrl, "", TestContext.Current.CancellationToken);
        AcmeResponse revoked = await client.PostAsync(RevokeCertUrl, Payload(issued), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, posted.StatusCode);
        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
        Assert.Equal([(StoredConfigurationString, 4711)], harness.CertificationAuthorityClient.Retrievals);
        Assert.Equal(StoredConfigurationString, Assert.Single(harness.CertificationAuthorityClient.Revocations).ConfigurationString);
        Assert.Empty(MovedEntries(harness));
    }

    [Fact]
    public async Task With_no_CA_of_that_name_listed_any_more_the_stored_address_is_asked()
    {
        // Nothing better is known: a Certification Authority that left the directory may still
        // answer at the address it issued from, and a lookup that finds nothing changes nothing.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        (string certificateUrl, X509Certificate2 issued) = await IssueAsync(harness, client, TestContext.Current.CancellationToken);
        await ExpireCacheAsync(harness, TestContext.Current.CancellationToken);
        harness.CertificationAuthorityClient.ConfigurationStrings.Remove(CertificationAuthorityName);

        AcmeResponse posted = await client.PostAsync(certificateUrl, "", TestContext.Current.CancellationToken);
        AcmeResponse revoked = await client.PostAsync(RevokeCertUrl, Payload(issued), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, posted.StatusCode);
        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
        Assert.Equal([(StoredConfigurationString, 4711)], harness.CertificationAuthorityClient.Retrievals);
        Assert.Equal(StoredConfigurationString, Assert.Single(harness.CertificationAuthorityClient.Revocations).ConfigurationString);
        Assert.Empty(MovedEntries(harness));
    }
}
