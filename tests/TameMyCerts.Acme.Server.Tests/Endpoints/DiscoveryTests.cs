using System.Net;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// What the directory offers reflects what is actually in Active Directory. A PKI administrator
/// who publishes a Certificate Template on a Certification Authority, or grants the Enrollment
/// Identity Enroll on it, sees the Profile appear within minutes without restarting anything — and
/// a domain controller outage does not take issuance down. The Enroll permission is the only
/// control (ADR 0050).
/// </summary>
public sealed class DiscoveryTests
{
    private const string CertificationAuthority = "CONTOSO-ISSUING-CA";
    private const string CertificateTemplate = "AcmeWebServer";
    private const string DirectoryPath = "/acme/directory";

    private static readonly TimeSpan s_refreshInterval = TimeSpan.FromMinutes(5);

    private static async Task<string> ProfilesAsync(HttpClient client, CancellationToken cancellationToken)
    {
        using HttpResponseMessage response = await client.GetAsync(DirectoryPath, cancellationToken);
        string body = await response.Content.ReadAsStringAsync(cancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        return RawJson.Raw(RawJson.Raw(body, "meta"), "profiles");
    }

    /// <summary>A directory with no Profile to offer is refused, not served empty (ADR 0055).</summary>
    private static async Task AssertNoProfileOfferedAsync(HttpClient client, CancellationToken cancellationToken)
    {
        using HttpResponseMessage response = await client.GetAsync(DirectoryPath, cancellationToken);
        string body = await response.Content.ReadAsStringAsync(cancellationToken);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Contains("\"type\":\"https://docs.tamemycerts.com/acme-server/problems/noProfileOffered\"", body);
    }

    /// <summary>Lets the refresh interval pass and runs the cycle, the way a deployment would within five minutes.</summary>
    private static async Task RefreshAsync(AcmeServerHarness harness, CancellationToken cancellationToken)
    {
        harness.Clock.Advance(s_refreshInterval);
        await harness.RunAllCyclesAsync(cancellationToken);
    }

    [Fact]
    public async Task A_Certificate_Template_published_on_a_Certification_Authority_becomes_a_profile_without_a_restart()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(CertificationAuthority);
        using HttpClient client = harness.CreateClient();
        await AssertNoProfileOfferedAsync(client, cancellationToken);

        harness.ActiveDirectory.Publish(CertificationAuthority, new CertificateTemplateSpec(CertificateTemplate));
        await RefreshAsync(harness, cancellationToken);

        Assert.Equal("""{"AcmeWebServer":"https://acme.example.test/profiles/AcmeWebServer"}""", await ProfilesAsync(client, cancellationToken));
    }

    [Fact]
    public async Task Granting_Enroll_to_the_Enrollment_Identity_is_what_makes_a_template_a_profile()
    {
        // The production control: a template the identity cannot enroll from is offered to nobody,
        // and granting Enroll on it exposes it over HTTP at the next refresh with nothing else
        // touched. The security chapter of the User Guide states the hazard that implies.
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            CertificationAuthority,
            new CertificateTemplateSpec(CertificateTemplate) { EnrollPermitted = false });
        using HttpClient client = harness.CreateClient();
        await AssertNoProfileOfferedAsync(client, cancellationToken);

        harness.ActiveDirectory.Replace(new CertificateTemplateSpec(CertificateTemplate));
        await RefreshAsync(harness, cancellationToken);

        Assert.Equal("""{"AcmeWebServer":"https://acme.example.test/profiles/AcmeWebServer"}""", await ProfilesAsync(client, cancellationToken));
    }

    [Fact]
    public async Task A_Certification_Authority_put_into_maintenance_mode_takes_its_templates_off_the_directory_at_the_next_refresh_and_a_second_publisher_keeps_them_on()
    {
        // The CA's own Request Certificates permission, which the CA writes to its directory
        // object, overrules every template it publishes (ADR 0061); with another publisher the
        // profile stays and submissions go there alone.
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority(CertificationAuthority, new CertificateTemplateSpec(CertificateTemplate))
            .WithCertificationAuthority("FABRIKAM-CA", new CertificateTemplateSpec(CertificateTemplate));
        using HttpClient client = harness.CreateClient();
        Assert.Equal("""{"AcmeWebServer":"https://acme.example.test/profiles/AcmeWebServer"}""", await ProfilesAsync(client, cancellationToken));

        harness.ActiveDirectory.SetEnrollPermitted(CertificationAuthority, permitted: false);
        await RefreshAsync(harness, cancellationToken);
        Assert.Equal("""{"AcmeWebServer":"https://acme.example.test/profiles/AcmeWebServer"}""", await ProfilesAsync(client, cancellationToken));
        using AcmeTestClient acme = new(harness);
        await acme.RegisterAsync(cancellationToken);
        AcmeResponse order = await acme.MakeReadyAsync(harness, cancellationToken, ("dns", "www.example.test"));
        using System.Security.Cryptography.ECDsa key = CertificateSigningRequests.NewKey();
        AcmeResponse finalized = await acme.FinalizeAsync(order, CertificateSigningRequests.WithoutSubject(key, "www.example.test"), cancellationToken);

        harness.ActiveDirectory.SetEnrollPermitted("FABRIKAM-CA", permitted: false);
        await RefreshAsync(harness, cancellationToken);

        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        Assert.Equal(
            AcmeServerHarness.ConfigurationStringOf("FABRIKAM-CA"),
            Assert.Single(harness.CertificationAuthorityClient.Submissions).ConfigurationString);
        await AssertNoProfileOfferedAsync(client, cancellationToken);
    }

    [Fact]
    public async Task A_change_is_not_seen_before_the_refresh_interval_has_passed()
    {
        // The cycle runs every half minute; the directory is read every five. In between, the view
        // stands.
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(CertificationAuthority);
        using HttpClient client = harness.CreateClient();

        harness.ActiveDirectory.Publish(CertificationAuthority, new CertificateTemplateSpec(CertificateTemplate));
        harness.Clock.Advance(s_refreshInterval - TimeSpan.FromSeconds(30));
        await harness.RunAllCyclesAsync(cancellationToken);

        await AssertNoProfileOfferedAsync(client, cancellationToken);
    }

    [Fact]
    public async Task A_domain_controller_outage_serves_the_last_known_good_view_rather_than_going_dark()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            CertificationAuthority,
            new CertificateTemplateSpec(CertificateTemplate));
        using HttpClient client = harness.CreateClient();

        harness.ActiveDirectory.Failure = new InvalidOperationException("The LDAP server is unavailable.");
        await RefreshAsync(harness, cancellationToken);

        Assert.Equal("""{"AcmeWebServer":"https://acme.example.test/profiles/AcmeWebServer"}""", await ProfilesAsync(client, cancellationToken));
    }

    [Fact]
    public async Task A_domain_controller_outage_does_not_fail_the_background_cycle()
    {
        // The outage is logged prominently where an administrator looks; the cycle's other work —
        // Validation, cleanup — goes on regardless.
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(CertificationAuthority);
        using HttpClient client = harness.CreateClient();
        harness.ActiveDirectory.Failure = new InvalidOperationException("The LDAP server is unavailable.");
        harness.Clock.Advance(s_refreshInterval);

        Assert.True((await harness.RunAllCyclesAsync(cancellationToken)).Succeeded);
    }

    [Fact]
    public async Task Recovers_from_an_outage_at_the_next_refresh()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = new();
        harness.ActiveDirectory.Failure = new InvalidOperationException("The LDAP server is unavailable.");
        using HttpClient client = harness.CreateClient();
        await AssertNoProfileOfferedAsync(client, cancellationToken);

        harness.ActiveDirectory.Failure = null;
        harness.ActiveDirectory.AddCertificationAuthority(CertificationAuthority, new CertificateTemplateSpec(CertificateTemplate));
        await RefreshAsync(harness, cancellationToken);

        Assert.Equal("""{"AcmeWebServer":"https://acme.example.test/profiles/AcmeWebServer"}""", await ProfilesAsync(client, cancellationToken));
    }

    [Fact]
    public async Task Two_Certification_Authorities_of_one_name_cost_the_view_the_second_and_not_the_start()
    {
        // Nothing addresses a Certification Authority by name from outside any more, so a
        // collision the directory should never hold is logged and skipped rather than refused.
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority(CertificationAuthority, new CertificateTemplateSpec(CertificateTemplate))
            .WithCertificationAuthority("contoso-issuing-ca", new CertificateTemplateSpec("AcmeCodeSigning"));
        using HttpClient client = harness.CreateClient();

        Assert.Equal("""{"AcmeWebServer":"https://acme.example.test/profiles/AcmeWebServer"}""", await ProfilesAsync(client, cancellationToken));
    }

    [Fact]
    public async Task A_template_that_is_not_Servable_is_not_a_profile_and_the_Readiness_Report_says_why()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            CertificationAuthority,
            new CertificateTemplateSpec(CertificateTemplate) { IsOfflineTemplate = false });
        using HttpClient client = harness.CreateClient();

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, cancellationToken);

        await AssertNoProfileOfferedAsync(client, cancellationToken);
        Assert.Contains(
            """{"certificationAuthority":"CONTOSO-ISSUING-CA","certificateTemplate":"AcmeWebServer","certificateTemplateOid":"1.3.6.1.4.1.311.21.8.1000.3356447620","servable":false,"defect":"NotOfflineTemplate","detail":"Certificate Template 'AcmeWebServer' builds the subject from Active Directory instead of taking it from the request. An ACME client supplies the names it wants certified, so only a template configured to supply them in the request can be served.",""",
            ready.Body);
    }
}
