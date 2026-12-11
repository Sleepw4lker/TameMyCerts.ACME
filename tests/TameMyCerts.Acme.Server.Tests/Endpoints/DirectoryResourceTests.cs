using System.Net;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// The directory resource, asserted on the raw response body. Several required behaviours are the
/// serialisation — a single line, an absent member — and deserialising would hide exactly those.
/// There is one directory (ADR 0050); what it offers is listed under <c>meta.profiles</c>.
/// </summary>
public sealed class DirectoryResourceTests
{
    private const string CertificationAuthority = "CONTOSO-ISSUING-CA";
    private const string CertificateTemplate = "AcmeWebServer";
    private const string DirectoryPath = "/acme/directory";

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            CertificationAuthority,
            new CertificateTemplateSpec(CertificateTemplate) { DisplayName = "ACME Web Server" });

    private static async Task<(HttpResponseMessage Response, string Body)> GetAsync(
        AcmeServerHarness harness,
        string path,
        CancellationToken cancellationToken)
    {
        using HttpClient client = harness.CreateClient();
        HttpResponseMessage response = await client.GetAsync(path, cancellationToken);

        return (response, await response.Content.ReadAsStringAsync(cancellationToken));
    }

    [Fact]
    public async Task Advertises_nonce_account_order_revocation_key_change_renewal_information_and_the_profiles()
    {
        using AcmeServerHarness harness = Harness();

        (HttpResponseMessage response, string body) =
            await GetAsync(harness, DirectoryPath, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("application/json", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal(
            """{"newNonce":"https://acme.example.test/acme/new-nonce","newAccount":"https://acme.example.test/acme/new-account","newOrder":"https://acme.example.test/acme/new-order","revokeCert":"https://acme.example.test/acme/revoke-cert","keyChange":"https://acme.example.test/acme/key-change","renewalInfo":"https://acme.example.test/acme/renewal-info","meta":{"profiles":{"AcmeWebServer":"https://acme.example.test/profiles/AcmeWebServer"}}}""",
            body);
    }

    [Fact]
    public async Task Emits_JSON_compact_and_on_a_single_line_because_acme_sh_parses_it_with_a_regex()
    {
        // acme.sh extracts the authorizations array with a line-oriented regular expression, so a
        // pretty-printed body breaks it. This is a client accommodation, not a formatting taste.
        using AcmeServerHarness harness = Harness();

        (_, string body) = await GetAsync(harness, DirectoryPath, TestContext.Current.CancellationToken);

        Assert.DoesNotContain('\n', body);
        Assert.DoesNotContain(": ", body);
    }

    [Fact]
    public async Task Does_not_advertise_pre_authorization_or_external_account_binding()
    {
        // Advertising newAuthz would invite a pre-authorization request this ACME Server cannot
        // serve, and externalAccountRequired is never set.
        using AcmeServerHarness harness = Harness();

        (_, string body) = await GetAsync(harness, DirectoryPath, TestContext.Current.CancellationToken);

        Assert.DoesNotContain("newAuthz", body);
        Assert.DoesNotContain("externalAccountRequired", body);
    }

    [Fact]
    public async Task Lists_every_Servable_Certificate_Template_once_by_cn_however_many_Certification_Authorities_publish_it()
    {
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority(
                CertificationAuthority,
                new CertificateTemplateSpec(CertificateTemplate) { DisplayName = "ACME Web Server" },
                new CertificateTemplateSpec("AcmeClientServer") { DisplayName = "ACME Client and Server" },
                new CertificateTemplateSpec("Blocked") { IsOfflineTemplate = false })
            .WithCertificationAuthority("FABRIKAM-ISSUING-CA", new CertificateTemplateSpec(CertificateTemplate) { DisplayName = "ACME Web Server" });

        (_, string body) = await GetAsync(harness, DirectoryPath, TestContext.Current.CancellationToken);

        Assert.EndsWith(
            """"meta":{"profiles":{"AcmeClientServer":"https://acme.example.test/profiles/AcmeClientServer","AcmeWebServer":"https://acme.example.test/profiles/AcmeWebServer"}}}"""",
            body);
    }

    [Fact]
    public async Task The_old_directory_paths_per_Published_Template_are_gone()
    {
        using AcmeServerHarness harness = Harness();

        (HttpResponseMessage response, _) = await GetAsync(
            harness,
            $"/acme/{CertificationAuthority}/{CertificateTemplate}/directory",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }
}
