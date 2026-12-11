using System.Net;
using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Server.Protocol;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// A client naming the Certificate Template it wants as the Order's profile
/// (draft-ietf-acme-profiles): how a deployment with two templates for one kind of key lets the
/// client say which, and what a client is told when it names one it cannot have (ADR 0050).
/// </summary>
public sealed class ProfileTests
{
    private const string DnsName = "www.example.test";
    private const string CertificationAuthority = "CONTOSO-ISSUING-CA";

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            CertificationAuthority,
            new CertificateTemplateSpec("AcmeWebServer"),
            new CertificateTemplateSpec("AcmeWebServerRsa").ForRsa());

    private static string InvalidProfile(string detail) =>
        $$"""{"type":"urn:ietf:params:acme:error:invalidProfile","detail":"{{detail}}","status":400}""";

    [Fact]
    public async Task An_Order_naming_a_profile_is_issued_from_that_template_and_reports_it_from_the_start()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        using RSA key = CertificateSigningRequests.NewRsaKey();

        AcmeResponse order = await client.MakeReadyWithProfileAsync(harness, "AcmeWebServerRsa", TestContext.Current.CancellationToken, ("dns", DnsName));
        AcmeResponse finalized = await client.FinalizeAsync(order, CertificateSigningRequests.WithoutSubject(key, DnsName), TestContext.Current.CancellationToken);

        Assert.EndsWith(""","profile":"AcmeWebServerRsa"}""", order.Body);
        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        Assert.EndsWith(""","profile":"AcmeWebServerRsa"}""", finalized.Body);
        Assert.Equal("AcmeWebServerRsa", Assert.Single(harness.CertificationAuthorityClient.Submissions).CertificateTemplateName);
    }

    [Fact]
    public async Task A_profile_name_is_matched_case_insensitively_as_a_cn_is_and_reported_as_the_catalog_spells_it()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse order = await client.NewOrderWithProfileAsync("acmewebserverrsa", DnsName, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, order.StatusCode);
        Assert.EndsWith(""","profile":"AcmeWebServerRsa"}""", order.Body);
    }

    [Fact]
    public async Task A_profile_nothing_carries_is_refused_as_invalidProfile_pointing_at_the_directory()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse order = await client.NewOrderWithProfileAsync("WebServer", DnsName, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, order.StatusCode);
        Assert.Equal(
            InvalidProfile("This ACME Server offers no profile named 'WebServer'. The profiles it offers are listed under meta.profiles in the directory. Use a name exactly as listed there."),
            order.Body);
    }

    public static TheoryData<ServabilityDefect, CertificateTemplateSpec> NotServableTemplates() => new()
    {
        { ServabilityDefect.EnrollPermissionMissing, new CertificateTemplateSpec("AcmeWebServer") { EnrollPermitted = false } },
        { ServabilityDefect.RequiresManagerApproval, new CertificateTemplateSpec("AcmeWebServer") { RequiresManagerApproval = true } },
        { ServabilityDefect.NotOfflineTemplate, new CertificateTemplateSpec("AcmeWebServer") { IsOfflineTemplate = false } },
        { ServabilityDefect.TemplateSchemaVersionUnsupported, new CertificateTemplateSpec("AcmeWebServer") { SchemaVersion = 2 } },
        { ServabilityDefect.NoExtendedKeyUsage, new CertificateTemplateSpec("AcmeWebServer") { ExtendedKeyUsages = [] } },
        { ServabilityDefect.AnyExtendedKeyUsage, new CertificateTemplateSpec("AcmeWebServer") { ExtendedKeyUsages = ["2.5.29.37.0"] } },
        { ServabilityDefect.KeyAlgorithmUnsupported, new CertificateTemplateSpec("AcmeWebServer") { KeyAlgorithm = "SLH-DSA" } },
        { ServabilityDefect.RequestAgentSignatureCountUnsupported, new CertificateTemplateSpec("AcmeWebServer") { RequestAgentSignatureCount = 2 } },
    };

    [Theory]
    [MemberData(nameof(NotServableTemplates))]
    public async Task A_profile_that_cannot_be_served_is_refused_exactly_as_a_name_nothing_carries_and_the_defect_goes_to_the_log(
        ServabilityDefect defect,
        CertificateTemplateSpec template)
    {
        // A client learns nothing about the PKI beyond what the landing page shows (ADR 0086):
        // a template that exists and is not Servable answers as a name nothing carries, whatever
        // stops it. Another template is Servable: with none, the whole directory is refused
        // instead (ADR 0055).
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithSetting("Logging:LogLevel:Default", "Information")
            .WithCertificationAuthority(CertificationAuthority, template, new CertificateTemplateSpec("AcmeWebServerRsa").ForRsa());
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse notServable = await client.NewOrderWithProfileAsync(template.Name, DnsName, TestContext.Current.CancellationToken);
        AcmeResponse unknown = await client.NewOrderWithProfileAsync("NothingCarriesThis", DnsName, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, notServable.StatusCode);
        Assert.Equal(unknown.StatusCode, notServable.StatusCode);
        Assert.Equal(unknown.ContentType, notServable.ContentType);
        Assert.Equal(
            unknown.Body.Replace("NothingCarriesThis", template.Name, StringComparison.Ordinal),
            notServable.Body);

        LogCaptureEntry entry = Assert.Single(
            harness.Log.Entries,
            e => e.Message.Contains("is not Servable", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Information, entry.Level);
        Assert.Contains($"Certificate Template {template.Name}", entry.Message);
        Assert.Contains(ProfileProblems.Describe(defect, template.Name, template.KeyAlgorithm ?? string.Empty), entry.Message);
        Assert.Contains($"Account {client.AccountId}", entry.Message);
    }

    [Theory]
    [InlineData("")]
    [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")]
    public async Task A_profile_that_cannot_be_a_cn_is_malformed(string profile)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse order = await client.NewOrderWithProfileAsync(profile, DnsName, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, order.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:malformed","detail":"The profile field must name one of the profiles the directory lists under meta.profiles, which is at most 64 characters.","status":400}""",
            order.Body);
    }

    [Fact]
    public async Task A_named_profile_that_does_not_accept_the_CSR_s_key_is_badCSR_naming_what_it_accepts()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        using ECDsa key = CertificateSigningRequests.NewKey();
        AcmeResponse order = await client.MakeReadyWithProfileAsync(harness, "AcmeWebServerRsa", TestContext.Current.CancellationToken, ("dns", DnsName));

        AcmeResponse refused = await client.FinalizeAsync(order, CertificateSigningRequests.WithoutSubject(key, DnsName), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:badCSR","detail":"The CSR's key is ECDSA P-256, which profile 'AcmeWebServerRsa' does not accept. Accepted: RSA of at least 2048 bits.","status":400}""",
            refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
    }

    [Fact]
    public async Task A_named_profile_that_stopped_being_Servable_before_finalization_is_refused_then_and_the_Order_stays_ready()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Logging:LogLevel:Default", "Information");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        using ECDsa key = CertificateSigningRequests.NewKey();
        AcmeResponse order = await client.MakeReadyWithProfileAsync(harness, "AcmeWebServer", TestContext.Current.CancellationToken, ("dns", DnsName));
        harness.ActiveDirectory.Replace(new CertificateTemplateSpec("AcmeWebServer") { RequiresManagerApproval = true });
        harness.Clock.Advance(TimeSpan.FromMinutes(5));
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AcmeResponse refused = await client.FinalizeAsync(order, CertificateSigningRequests.WithoutSubject(key, DnsName), TestContext.Current.CancellationToken);
        AcmeResponse polled = await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            InvalidProfile("This ACME Server no longer offers the profile 'AcmeWebServer'. The profiles it offers are listed under meta.profiles in the directory; place a new Order."),
            refused.Body);
        Assert.StartsWith("""{"status":"ready",""", polled.Body);

        // Nothing of the defect reaches the client; the administrator finds it beside the Account and Order.
        LogCaptureEntry entry = Assert.Single(
            harness.Log.Entries,
            e => e.Message.Contains("is no longer Servable", StringComparison.Ordinal));
        string orderId = order.Location![(order.Location!.LastIndexOf('/') + 1)..];
        Assert.Equal(LogLevel.Information, entry.Level);
        Assert.Contains(ProfileProblems.Describe(ServabilityDefect.RequiresManagerApproval, "AcmeWebServer", "ECDSA_P256"), entry.Message);
        Assert.Contains($"Order {orderId} of Account {client.AccountId}", entry.Message);
    }

    [Fact]
    public async Task A_named_profile_deleted_before_finalization_is_unknown_then()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Logging:LogLevel:Default", "Information");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        using ECDsa key = CertificateSigningRequests.NewKey();
        AcmeResponse order = await client.MakeReadyWithProfileAsync(harness, "AcmeWebServer", TestContext.Current.CancellationToken, ("dns", DnsName));
        harness.ActiveDirectory.Delete("AcmeWebServer");
        harness.Clock.Advance(TimeSpan.FromMinutes(5));
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AcmeResponse refused = await client.FinalizeAsync(order, CertificateSigningRequests.WithoutSubject(key, DnsName), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Contains("offers no profile named 'AcmeWebServer'", refused.Body);
        Assert.Contains(harness.Log.Entries, e => e.Level == LogLevel.Information && e.Message.Contains("no longer published by any Certification Authority", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("AcmeWebServerRsa\\nsan:upn=x")]
    [InlineData("AcmeWebServerRsa:x")]
    [InlineData("AcmeWebServerRsa\\r")]
    public async Task A_profile_carrying_a_line_break_or_a_colon_is_refused_as_a_name_nothing_carries_and_creates_no_Order(string profileJson)
    {
        // The profile is only a lookup key: what reaches the Certification Authority's request
        // attributes is the catalog's name, so a line break or a colon in it matches no template
        // and gets no Order. The profile is given as it is written in the JSON payload, escapes
        // included, which is also how the detail echoes it.
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(cancellationToken);
        AcmeResponse unknown = await client.NewOrderWithProfileAsync("NothingCarriesThis", DnsName, cancellationToken);
        string before = await DatabaseState.OfAsync(harness, cancellationToken);

        AcmeResponse hostile = await client.NewOrderWithProfileAsync(profileJson, DnsName, cancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, hostile.StatusCode);
        Assert.Equal(unknown.ContentType, hostile.ContentType);
        Assert.Equal(unknown.Body.Replace("NothingCarriesThis", profileJson, StringComparison.Ordinal), hostile.Body);
        Assert.Null(hostile.Location);
        Assert.Equal(before, await DatabaseState.OfAsync(harness, cancellationToken));
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
    }

    [Fact]
    public async Task An_Order_naming_its_profile_in_another_case_submits_the_catalog_s_spelling_as_the_Certificate_Template_attribute()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        using RSA key = CertificateSigningRequests.NewRsaKey();

        AcmeResponse order = await client.MakeReadyWithProfileAsync(harness, "acmewebserverrsa", TestContext.Current.CancellationToken, ("dns", DnsName));
        AcmeResponse finalized = await client.FinalizeAsync(order, CertificateSigningRequests.WithoutSubject(key, DnsName), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        CertificateSubmission submission = Assert.Single(harness.CertificationAuthorityClient.Submissions);
        Assert.Equal("AcmeWebServerRsa", submission.CertificateTemplateName);
        Assert.Equal("CertificateTemplate:AcmeWebServerRsa", submission.RenderAttributes().Split('\n')[0]);
    }
}
