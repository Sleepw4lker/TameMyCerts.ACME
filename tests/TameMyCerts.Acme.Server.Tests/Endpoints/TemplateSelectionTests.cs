using System.Net;
using System.Security.Cryptography;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// How a CSR finds its Certificate Template when the Order named no profile: by the key it is for
/// and the extended key usages it asks for, with a refusal rather than a guess when that leaves
/// more than one (ADR 0050). The CSR is the first thing that says what kind of key a client has,
/// so this is decided at finalization.
/// </summary>
public sealed class TemplateSelectionTests
{
    private const string DnsName = "www.example.test";
    private const string CertificationAuthority = "CONTOSO-ISSUING-CA";
    private const string ServerAuthentication = CertificateTemplateSpec.ServerAuthentication;
    private const string ClientAuthentication = CertificateTemplateSpec.ClientAuthentication;
    private const string CodeSigning = "1.3.6.1.5.5.7.3.3";

    private static AcmeServerHarness Harness(params CertificateTemplateSpec[] templates) =>
        new AcmeServerHarness().WithCertificationAuthority(CertificationAuthority, templates);

    private static string BadCsr(string detail) =>
        $$"""{"type":"urn:ietf:params:acme:error:badCSR","detail":"{{detail}}","status":400}""";

    /// <summary>
    /// A ready Order whose first finalize reached no Certification Authority, so that it is ready
    /// again, and the order object as polled after it.
    /// </summary>
    private static async Task<(AcmeResponse Order, AcmeResponse Polled)> UnreachedAsync(
        AcmeServerHarness harness,
        AcmeTestClient client,
        string? profile,
        byte[] csr,
        CancellationToken cancellationToken)
    {
        await client.RegisterAsync(cancellationToken);
        AcmeResponse order = profile is null
            ? await client.MakeReadyAsync(harness, cancellationToken, ("dns", DnsName))
            : await client.MakeReadyWithProfileAsync(harness, profile, cancellationToken, ("dns", DnsName));
        harness.CertificationAuthorityClient.SubmitFailure = new CertificationAuthorityUnreachableException("The RPC server is unavailable. 0x800706BA");

        AcmeResponse unavailable = await client.FinalizeAsync(order, csr, cancellationToken);
        AcmeResponse polled = await client.PostAsync(order.Location!, "", cancellationToken);
        harness.CertificationAuthorityClient.SubmitFailure = null;

        Assert.Equal(HttpStatusCode.ServiceUnavailable, unavailable.StatusCode);
        Assert.StartsWith("""{"status":"ready",""", polled.Body);

        return (order, polled);
    }

    private static async Task<AcmeResponse> FinalizeAsync(AcmeServerHarness harness, AcmeTestClient client, byte[] csr, CancellationToken cancellationToken)
    {
        await client.RegisterAsync(cancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, cancellationToken, ("dns", DnsName));

        return await client.FinalizeAsync(order, csr, cancellationToken);
    }

    [Theory]
    [InlineData("ES256", "AcmeWebServer")]
    [InlineData("RS256", "AcmeWebServerRsa")]
    public async Task The_key_in_the_CSR_picks_the_template_that_accepts_it_and_the_Order_reports_it_from_then_on(string keyKind, string expected)
    {
        using AcmeServerHarness harness = Harness(
            new CertificateTemplateSpec("AcmeWebServer"),
            new CertificateTemplateSpec("AcmeWebServerRsa").ForRsa());
        using AcmeTestClient client = new(harness);
        using AsymmetricAlgorithm key = keyKind is "RS256" ? CertificateSigningRequests.NewRsaKey() : CertificateSigningRequests.NewKey();

        AcmeResponse finalized = await FinalizeAsync(harness, client, CertificateSigningRequests.WithoutSubject(key, DnsName), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        Assert.EndsWith($$""","profile":"{{expected}}"}""", finalized.Body);
        Assert.Equal(expected, Assert.Single(harness.CertificationAuthorityClient.Submissions).CertificateTemplateName);
    }

    [Fact]
    public async Task A_key_no_template_accepts_is_badCSR_naming_what_would_have_been_accepted_and_the_Order_stays_ready()
    {
        using AcmeServerHarness harness = Harness(new CertificateTemplateSpec("AcmeWebServer"));
        using AcmeTestClient client = new(harness);
        using RSA key = CertificateSigningRequests.NewRsaKey();

        AcmeResponse refused = await FinalizeAsync(harness, client, CertificateSigningRequests.WithoutSubject(key, DnsName), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            BadCsr("The CSR's key is RSA 2048, which profile 'AcmeWebServer' does not accept. Accepted: ECDSA P-256."),
            refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
    }

    [Fact]
    public async Task An_RSA_key_below_the_template_s_minimum_is_refused_with_the_minimum()
    {
        using AcmeServerHarness harness = Harness(new CertificateTemplateSpec("AcmeWebServerRsa").ForRsa() with { MinimumKeySize = 3072 });
        using AcmeTestClient client = new(harness);
        using RSA key = CertificateSigningRequests.NewRsaKey();

        AcmeResponse refused = await FinalizeAsync(harness, client, CertificateSigningRequests.WithoutSubject(key, DnsName), TestContext.Current.CancellationToken);

        Assert.Equal(
            BadCsr("The CSR's key is RSA 2048, which profile 'AcmeWebServerRsa' does not accept. Accepted: RSA of at least 3072 bits."),
            refused.Body);
    }

    [Fact]
    public async Task Two_templates_matching_the_CSR_in_one_tier_are_refused_with_a_type_of_this_server_s_own_rather_than_guessed_between()
    {
        using AcmeServerHarness harness = Harness(
            new CertificateTemplateSpec("AcmeWebServer"),
            new CertificateTemplateSpec("AcmeIntranet"));
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();

        AcmeResponse refused = await FinalizeAsync(harness, client, CertificateSigningRequests.WithoutSubject(key, DnsName), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            """{"type":"https://docs.tamemycerts.com/acme-server/problems/ambiguousProfile","detail":"More than one profile fits this CSR: 'AcmeIntranet', 'AcmeWebServer'. Ask your PKI administrators to resolve it. Until then, name one of them as the profile when placing the Order, which ties the client to it.","status":400}""",
            refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
    }

    [Fact]
    public async Task A_CSR_asking_for_server_and_client_authentication_picks_the_template_offering_exactly_both()
    {
        using AcmeServerHarness harness = Harness(
            new CertificateTemplateSpec("AcmeWebServer"),
            new CertificateTemplateSpec("AcmeClientServer") { ExtendedKeyUsages = [ServerAuthentication, ClientAuthentication] });
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();

        AcmeResponse finalized = await FinalizeAsync(
            harness,
            client,
            CertificateSigningRequests.WithExtendedKeyUsages(key, [ServerAuthentication, ClientAuthentication], DnsName),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        Assert.Equal("AcmeClientServer", Assert.Single(harness.CertificationAuthorityClient.Submissions).CertificateTemplateName);
    }

    [Fact]
    public async Task An_extended_key_usage_set_no_template_offers_exactly_is_badCSR_naming_it()
    {
        using AcmeServerHarness harness = Harness(new CertificateTemplateSpec("AcmeWebServer"));
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();

        AcmeResponse refused = await FinalizeAsync(
            harness,
            client,
            CertificateSigningRequests.WithExtendedKeyUsages(key, [CodeSigning], DnsName),
            TestContext.Current.CancellationToken);

        Assert.Equal(
            BadCsr($"The CSR asks for extended key usage {CodeSigning}. No profile offers exactly these. Ask your PKI administrators for one, or have the client stop asking for these usages."),
            refused.Body);
    }

    [Fact]
    public async Task A_CSR_asking_for_more_usages_than_the_only_template_offers_is_issued_from_it()
    {
        // acme.sh asks for serverAuth and clientAuth on every CSR (lab run 270).
        using AcmeServerHarness harness = Harness(new CertificateTemplateSpec("AcmeWebServer"));
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();

        AcmeResponse finalized = await FinalizeAsync(
            harness,
            client,
            CertificateSigningRequests.WithExtendedKeyUsages(key, [ServerAuthentication, ClientAuthentication], DnsName),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        Assert.Equal("AcmeWebServer", Assert.Single(harness.CertificationAuthorityClient.Submissions).CertificateTemplateName);
    }

    [Fact]
    public async Task A_named_profile_offering_less_than_the_requested_usages_is_issued_from()
    {
        using AcmeServerHarness harness = Harness(new CertificateTemplateSpec("AcmeWebServer"));
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyWithProfileAsync(harness, "AcmeWebServer", TestContext.Current.CancellationToken, ("dns", DnsName));

        AcmeResponse finalized = await client.FinalizeAsync(
            order,
            CertificateSigningRequests.WithExtendedKeyUsages(key, [ServerAuthentication, ClientAuthentication], DnsName),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
    }

    [Fact]
    public async Task A_named_profile_is_issued_from_whatever_usages_the_CSR_asks_for()
    {
        using AcmeServerHarness harness = Harness(new CertificateTemplateSpec("AcmeWebServer"));
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyWithProfileAsync(harness, "AcmeWebServer", TestContext.Current.CancellationToken, ("dns", DnsName));

        AcmeResponse finalized = await client.FinalizeAsync(
            order,
            CertificateSigningRequests.WithExtendedKeyUsages(key, [CodeSigning], DnsName),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        Assert.Single(harness.CertificationAuthorityClient.Submissions);
    }

    [Fact]
    public async Task A_CSR_for_the_Account_key_is_refused_as_malformed_in_Boulder_s_words()
    {
        using AcmeServerHarness harness = Harness(new CertificateTemplateSpec("AcmeWebServer"));
        ECDsa key = CertificateSigningRequests.NewKey();
        using AcmeTestClient client = new(harness, AcmeSigningKey.FromEcdsa(key));

        AcmeResponse refused = await FinalizeAsync(harness, client, CertificateSigningRequests.WithoutSubject(key, DnsName), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:malformed","detail":"certificate public key must be different than account key","status":400}""",
            refused.Body);
    }

    [Fact]
    public async Task A_CSR_for_the_Account_s_RSA_key_is_refused_however_the_algorithm_identifier_is_encoded()
    {
        // The same key with rsaEncryption's NULL parameters left out is still the Account key.
        using AcmeServerHarness harness = Harness(new CertificateTemplateSpec("AcmeWebServer").ForRsa());
        RSA key = CertificateSigningRequests.NewRsaKey();
        using AcmeTestClient client = new(harness, AcmeSigningKey.FromRsa(key));

        AcmeResponse refused = await FinalizeAsync(
            harness, client, CertificateSigningRequests.WithRsaKeyWithoutNullParameters(key, DnsName), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:malformed","detail":"certificate public key must be different than account key","status":400}""",
            refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
    }

    [Fact]
    public async Task An_ML_DSA_CSR_finds_an_ML_DSA_template_where_the_host_can_verify_it()
    {
        Assert.SkipUnless(MLDsa.IsSupported, "This host's CNG has no post-quantum support.");
        using AcmeServerHarness harness = Harness(
            new CertificateTemplateSpec("AcmeWebServer"),
            new CertificateTemplateSpec("AcmeWebServerPqc") { KeyAlgorithm = "ML-DSA:65", MinimumKeySize = 15616 });
        using AcmeTestClient client = new(harness);

        AcmeResponse finalized = await FinalizeAsync(harness, client, MlDsaFixture.SigningRequest, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        Assert.Equal("AcmeWebServerPqc", Assert.Single(harness.CertificationAuthorityClient.Submissions).CertificateTemplateName);
    }

    [Fact]
    public async Task On_a_host_that_cannot_verify_ML_DSA_the_template_is_no_profile_and_such_a_CSR_is_refused_with_the_reason()
    {
        // Server 2019 or 2022: the Readiness Report names the template as not Servable, the
        // directory does not list it, and a client that sends one anyway is told what its host needs.
        using AcmeServerHarness harness = Harness(
            new CertificateTemplateSpec("AcmeWebServer"),
            new CertificateTemplateSpec("AcmeWebServerPqc") { KeyAlgorithm = "ML-DSA:65", MinimumKeySize = 15616 });
        harness.KeySupport.Unverifiable.Add(KeyAlgorithm.MlDsa65);
        using AcmeTestClient client = new(harness);

        AcmeResponse directory = await client.GetAsync(AcmeTestClient.DirectoryUrl, TestContext.Current.CancellationToken);
        AcmeResponse refused = await FinalizeAsync(harness, client, MlDsaFixture.SigningRequest, TestContext.Current.CancellationToken);

        Assert.DoesNotContain("AcmeWebServerPqc", directory.Body);
        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            BadCsr("The CSR's key is ML-DSA-65, and this host cannot verify its signature: Windows Server 2025 at current patch level is required for ML-DSA. No profile is offered for such keys here."),
            refused.Body);
    }

    [Fact]
    public async Task A_successor_published_beside_the_template_it_supersedes_is_chosen_rather_than_refused()
    {
        // The migration ADR 0062 makes possible: the old template stays published for clients that
        // name it, and a client that names none moves onto the successor.
        using AcmeServerHarness harness = Harness(
            new CertificateTemplateSpec("AcmeWebServer"),
            new CertificateTemplateSpec("AcmeWebServer2") { SupersededTemplates = ["AcmeWebServer"] });
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();

        AcmeResponse finalized = await FinalizeAsync(harness, client, CertificateSigningRequests.WithoutSubject(key, DnsName), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        Assert.Equal("AcmeWebServer2", Assert.Single(harness.CertificationAuthorityClient.Submissions).CertificateTemplateName);
    }

    [Fact]
    public async Task A_successor_whose_usage_set_the_request_is_not_served_by_leaves_the_client_on_the_Superseded_Template()
    {
        // ADR 0062: a successor adding a usage serves neither tier of a request for Server
        // Authentication. The client is neither refused nor handed to the template offering
        // Server and Client Authentication beside it.
        using AcmeServerHarness harness = Harness(
            new CertificateTemplateSpec("AcmeWebServer"),
            new CertificateTemplateSpec("AcmeWebServer2") { SupersededTemplates = ["AcmeWebServer"], ExtendedKeyUsages = [ServerAuthentication, "1.3.6.1.5.5.8.2.2"] },
            new CertificateTemplateSpec("AcmeClientServer") { ExtendedKeyUsages = [ServerAuthentication, ClientAuthentication] });
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();

        AcmeResponse finalized = await FinalizeAsync(harness, client, CertificateSigningRequests.WithoutSubject(key, DnsName), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        Assert.Equal("AcmeWebServer", Assert.Single(harness.CertificationAuthorityClient.Submissions).CertificateTemplateName);
    }

    [Fact]
    public async Task A_successor_that_would_tie_with_a_third_template_leaves_the_client_on_the_Superseded_Template()
    {
        // #1062: a third template never takes a Superseded Template's clients. Without the
        // Superseded Template, its successor and the third template would tie in tier 2.
        using AcmeServerHarness harness = Harness(
            new CertificateTemplateSpec("AcmeWebServer"),
            new CertificateTemplateSpec("AcmeWebServer2") { SupersededTemplates = ["AcmeWebServer"], ExtendedKeyUsages = [ServerAuthentication, ClientAuthentication] },
            new CertificateTemplateSpec("AcmeClientServer") { ExtendedKeyUsages = [ServerAuthentication, ClientAuthentication] });
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();

        AcmeResponse finalized = await FinalizeAsync(harness, client, CertificateSigningRequests.WithoutSubject(key, DnsName), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        Assert.Equal("AcmeWebServer", Assert.Single(harness.CertificationAuthorityClient.Submissions).CertificateTemplateName);
    }

    [Fact]
    public async Task A_successor_Servable_only_on_another_Certification_Authority_takes_the_client_there()
    {
        // #1062: supersession is forest-wide; the Certification Authority is chosen after the template.
        const string fabrikam = "FABRIKAM-ISSUING-CA";
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority(CertificationAuthority, new CertificateTemplateSpec("AcmeWebServer"))
            .WithCertificationAuthority(fabrikam, new CertificateTemplateSpec("AcmeWebServer2") { SupersededTemplates = ["AcmeWebServer"] });
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();

        AcmeResponse finalized = await FinalizeAsync(harness, client, CertificateSigningRequests.WithoutSubject(key, DnsName), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        CertificateSubmission submission = Assert.Single(harness.CertificationAuthorityClient.Submissions);
        Assert.Equal("AcmeWebServer2", submission.CertificateTemplateName);
        Assert.Equal(AcmeServerHarness.ConfigurationStringOf(fabrikam), submission.ConfigurationString);
    }

    [Fact]
    public async Task A_superseded_template_a_client_names_is_still_issued_from_while_it_is_Servable()
    {
        // Supersedence never redirects a named profile: a pinned client keeps working until it is
        // reconfigured or the old template is withdrawn.
        using AcmeServerHarness harness = Harness(
            new CertificateTemplateSpec("AcmeWebServer"),
            new CertificateTemplateSpec("AcmeWebServer2") { SupersededTemplates = ["AcmeWebServer"] });
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyWithProfileAsync(harness, "AcmeWebServer", TestContext.Current.CancellationToken, ("dns", DnsName));

        AcmeResponse finalized = await client.FinalizeAsync(order, CertificateSigningRequests.WithoutSubject(key, DnsName), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        Assert.Equal("AcmeWebServer", Assert.Single(harness.CertificationAuthorityClient.Submissions).CertificateTemplateName);
    }

    [Fact]
    public async Task A_finalize_retried_after_no_Certification_Authority_was_reached_chooses_the_template_by_the_usages_of_the_CSR_it_carries()
    {
        // A retried finalize is a new finalize: the first CSR's template is no Profile the Order named.
        using AcmeServerHarness harness = Harness(
            new CertificateTemplateSpec("AcmeWebServer"),
            new CertificateTemplateSpec("AcmeClientServer") { ExtendedKeyUsages = [ServerAuthentication, ClientAuthentication] });
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        (AcmeResponse order, _) = await UnreachedAsync(harness, client, profile: null, CertificateSigningRequests.WithoutSubject(key, DnsName), TestContext.Current.CancellationToken);

        AcmeResponse retried = await client.FinalizeAsync(
            order,
            CertificateSigningRequests.WithExtendedKeyUsages(key, [ServerAuthentication, ClientAuthentication], DnsName),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, retried.StatusCode);
        Assert.EndsWith(""","profile":"AcmeClientServer"}""", retried.Body);
        Assert.Equal("AcmeClientServer", Assert.Single(harness.CertificationAuthorityClient.Submissions).CertificateTemplateName);
    }

    [Fact]
    public async Task A_finalize_retried_after_a_successor_became_Servable_is_issued_from_the_successor()
    {
        using AcmeServerHarness harness = Harness(new CertificateTemplateSpec("AcmeWebServer"));
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        byte[] csr = CertificateSigningRequests.WithoutSubject(key, DnsName);
        (AcmeResponse order, _) = await UnreachedAsync(harness, client, profile: null, csr, TestContext.Current.CancellationToken);
        harness.ActiveDirectory.Publish(CertificationAuthority, new CertificateTemplateSpec("AcmeWebServer2") { SupersededTemplates = ["AcmeWebServer"] });
        harness.Clock.Advance(TimeSpan.FromMinutes(5));
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AcmeResponse retried = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, retried.StatusCode);
        Assert.EndsWith(""","profile":"AcmeWebServer2"}""", retried.Body);
        Assert.Equal("AcmeWebServer2", Assert.Single(harness.CertificationAuthorityClient.Submissions).CertificateTemplateName);
    }

    [Fact]
    public async Task An_Order_that_named_no_profile_reports_none_while_it_is_ready_again_after_no_Certification_Authority_was_reached()
    {
        // The template chosen for a submission that never happened is no promise for the next one.
        using AcmeServerHarness harness = Harness(new CertificateTemplateSpec("AcmeWebServer"));
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();

        (_, AcmeResponse polled) = await UnreachedAsync(harness, client, profile: null, CertificateSigningRequests.WithoutSubject(key, DnsName), TestContext.Current.CancellationToken);

        Assert.DoesNotContain("\"profile\"", polled.Body);
    }

    [Fact]
    public async Task A_named_profile_retried_after_no_Certification_Authority_was_reached_keeps_its_template_and_name()
    {
        using AcmeServerHarness harness = Harness(
            new CertificateTemplateSpec("AcmeWebServer"),
            new CertificateTemplateSpec("AcmeClientServer") { ExtendedKeyUsages = [ServerAuthentication, ClientAuthentication] });
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        (AcmeResponse order, AcmeResponse polled) = await UnreachedAsync(harness, client, "AcmeWebServer", CertificateSigningRequests.WithoutSubject(key, DnsName), TestContext.Current.CancellationToken);

        AcmeResponse retried = await client.FinalizeAsync(
            order,
            CertificateSigningRequests.WithExtendedKeyUsages(key, [ServerAuthentication, ClientAuthentication], DnsName),
            TestContext.Current.CancellationToken);

        Assert.EndsWith(""","profile":"AcmeWebServer"}""", polled.Body);
        Assert.Equal(HttpStatusCode.OK, retried.StatusCode);
        Assert.EndsWith(""","profile":"AcmeWebServer"}""", retried.Body);
        Assert.Equal("AcmeWebServer", Assert.Single(harness.CertificationAuthorityClient.Submissions).CertificateTemplateName);
    }
}
