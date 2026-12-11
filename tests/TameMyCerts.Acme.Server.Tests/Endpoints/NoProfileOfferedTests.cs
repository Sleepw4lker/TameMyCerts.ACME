using System.Net;
using System.Security.Cryptography;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// What the ACME Server says while no Certificate Template is Servable: the directory, newOrder
/// and finalize are refused with 503 and a Retry-After, so that a client fails at its first request
/// and an administrator sees the deployment is not ready at the one URL everybody tries first,
/// rather than after a Challenge has been validated for a certificate nobody can issue (ADR 0055).
/// Only the Servable set decides: a last known good view served through an outage keeps serving.
/// </summary>
public sealed class NoProfileOfferedTests
{
    private const string DnsName = "www.example.test";
    private const string CertificationAuthority = "CONTOSO-ISSUING-CA";
    private const string CertificateTemplate = "AcmeWebServer";

    private const string Refusal =
        """{"type":"https://docs.tamemycerts.com/acme-server/problems/noProfileOffered","detail":"This ACME Server offers no profile at the moment. Its administrators find the reason in its Readiness Report.","status":503}""";

    private static readonly TimeSpan s_refreshInterval = TimeSpan.FromMinutes(5);

    /// <summary>A Certification Authority publishing one template the Enrollment Identity may not enroll from.</summary>
    private static AcmeServerHarness NothingServable() =>
        new AcmeServerHarness().WithCertificationAuthority(
            CertificationAuthority,
            new CertificateTemplateSpec(CertificateTemplate) { EnrollPermitted = false });

    private static void AssertRefused(AcmeResponse response)
    {
        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal("application/problem+json", response.ContentType);
        Assert.Equal("300", response.Header("Retry-After"));
        Assert.Equal(Refusal, response.Body);
    }

    [Fact]
    public async Task The_directory_is_refused_with_the_refresh_interval_as_Retry_After_when_no_template_is_Servable()
    {
        // The next read of Active Directory is the earliest the answer can change, so that is
        // when a client is told to look again.
        using AcmeServerHarness harness = NothingServable();
        using AcmeTestClient client = new(harness);

        AcmeResponse directory = await client.GetAsync(AcmeTestClient.DirectoryUrl, TestContext.Current.CancellationToken);

        AssertRefused(directory);
    }

    [Theory]
    [InlineData("00:00:00.500", "1")]
    [InlineData("00:00:01.500", "2")]
    public async Task A_refresh_interval_of_a_fractional_second_is_rounded_up_into_Retry_After(string refreshInterval, string retryAfter)
    {
        // Retry-After is whole seconds; truncating would tell a client to look again before the
        // next read of Active Directory, or at once.
        using AcmeServerHarness harness = NothingServable().WithSetting("Acme:Discovery:RefreshInterval", refreshInterval);
        using AcmeTestClient client = new(harness);

        AcmeResponse directory = await client.GetAsync(AcmeTestClient.DirectoryUrl, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, directory.StatusCode);
        Assert.Equal(retryAfter, directory.Header("Retry-After"));
    }

    [Fact]
    public async Task A_view_never_read_since_startup_is_refused_the_same_way()
    {
        // A domain controller outage at startup starts the ACME Server empty rather than failed,
        // and empty is refused for what it is: there is nothing to offer, whatever the reason.
        using AcmeServerHarness harness = new();
        harness.ActiveDirectory.Failure = new InvalidOperationException("The LDAP server is unavailable.");
        using AcmeTestClient client = new(harness);

        AcmeResponse directory = await client.GetAsync(AcmeTestClient.DirectoryUrl, TestContext.Current.CancellationToken);

        AssertRefused(directory);
    }

    [Fact]
    public async Task A_stale_view_that_offers_a_Profile_is_still_served()
    {
        // Staleness is the Readiness Report's business; the directory is refused on the Servable
        // set alone, so an outage masked by the last known good view does not take the door down.
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            CertificationAuthority,
            new CertificateTemplateSpec(CertificateTemplate));
        using AcmeTestClient client = new(harness);
        harness.ActiveDirectory.Failure = new InvalidOperationException("The LDAP server is unavailable.");
        harness.Clock.Advance(TimeSpan.FromMinutes(20));
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AcmeResponse directory = await client.GetAsync(AcmeTestClient.DirectoryUrl, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, directory.StatusCode);
        Assert.EndsWith("""
            "meta":{"profiles":{"AcmeWebServer":"https://acme.example.test/profiles/AcmeWebServer"}}}
            """.Trim(), directory.Body);
    }

    [Theory]
    [InlineData(null)]
    [InlineData(CertificateTemplate)]
    public async Task A_newOrder_is_refused_before_anything_is_placed_whether_or_not_it_names_a_profile(string? profile)
    {
        // An Account can still be registered: nothing about it needs a Profile. The Order is
        // where the waste would start, so the Order is where the refusal is.
        using AcmeServerHarness harness = NothingServable();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse refused = await client.NewOrderAsync(
            AcmeTestClient.OrderPayload(profile, null, [("dns", DnsName)]),
            TestContext.Current.CancellationToken);

        AssertRefused(refused);
        Assert.Null(refused.Location);
    }

    [Fact]
    public async Task A_finalization_is_refused_and_the_Order_stays_ready_to_finalize_once_a_template_is_Servable_again()
    {
        // The last template losing Enroll between placement and finalization is the deployment's
        // defect, not the Order's: nothing is written, and the same Order is issued once the
        // permission is back.
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            CertificationAuthority,
            new CertificateTemplateSpec(CertificateTemplate));
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        byte[] csr = CertificateSigningRequests.WithoutSubject(key, DnsName);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        harness.ActiveDirectory.Replace(new CertificateTemplateSpec(CertificateTemplate) { EnrollPermitted = false });
        harness.Clock.Advance(s_refreshInterval);
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AcmeResponse refused = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);
        harness.ActiveDirectory.Replace(new CertificateTemplateSpec(CertificateTemplate));
        harness.Clock.Advance(s_refreshInterval);
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        AcmeResponse finalized = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        AssertRefused(refused);
        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        Assert.Equal(CertificateTemplate, Assert.Single(harness.CertificationAuthorityClient.Submissions).CertificateTemplateName);
    }
}
