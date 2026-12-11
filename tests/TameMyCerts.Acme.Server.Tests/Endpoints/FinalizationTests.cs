using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Tests.Issuance;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// What finalization checks before anything reaches the Certification Authority: that the Order
/// is ready, that the CSR can be read, and that it names exactly the Order's Identifiers. A refused
/// CSR leaves the Order ready, so the client can send a better one.
/// </summary>
public sealed class FinalizationTests
{
    internal const string DnsName = "www.example.test";

    internal static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    internal static string BadCsr(string detail) =>
        $$"""{"type":"urn:ietf:params:acme:error:badCSR","detail":"{{detail}}","status":400}""";

    [Fact]
    public async Task A_pending_Order_cannot_be_finalized()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.NewOrderAsync(
            """{"identifiers":[{"type":"dns","value":"www.example.test"}]}""",
            TestContext.Current.CancellationToken);
        using ECDsa key = CertificateSigningRequests.NewKey();

        AcmeResponse refused = await client.FinalizeAsync(
            order,
            CertificateSigningRequests.WithoutSubject(key, DnsName),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:orderNotReady","detail":"The Order is pending; only a ready Order can be finalized. Complete a Challenge of every Authorization first.","status":403}""",
            refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
    }

    private static string NotReady(string status) =>
        $$"""{"type":"urn:ietf:params:acme:error:orderNotReady","detail":"The Order is {{status}}; only a ready Order can be finalized. Poll the Order for its outcome, or place a new one.","status":403}""";

    [Fact]
    public async Task A_valid_Order_cannot_be_finalized_again()
    {
        // RFC 8555 §7.4: a finalize of an Order that is not ready is orderNotReady, whatever the
        // CSR. The Certification Authority is asked once.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();
        byte[] csr = CertificateSigningRequests.WithoutSubject(key, DnsName);
        await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        AcmeResponse refused = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Equal(NotReady("valid"), refused.Body);
        Assert.Null(refused.Location);
        Assert.Single(harness.CertificationAuthorityClient.Submissions);
    }

    [Fact]
    public async Task A_processing_Order_cannot_be_finalized_again()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();
        byte[] csr = CertificateSigningRequests.WithoutSubject(key, DnsName);
        AcmeResponse? duringSubmission = null;
        harness.CertificationAuthorityClient.WhileSubmitting = async _ =>
            duringSubmission = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        AcmeResponse finalized = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.NotNull(duringSubmission);
        Assert.Equal(HttpStatusCode.Forbidden, duringSubmission.StatusCode);
        Assert.Equal(NotReady("processing"), duringSubmission.Body);
        Assert.Null(duringSubmission.Location);
        Assert.StartsWith("""{"status":"valid",""", finalized.Body);
        Assert.Single(harness.CertificationAuthorityClient.Submissions);
    }

    [Fact]
    public async Task A_finalize_that_another_node_s_submission_overtook_answers_the_processing_Order_with_Retry_After()
    {
        // Both finalizations found the Order ready; the other node wrote its intent first, so this
        // one submits nothing and answers the Order as the other left it: processing, with the
        // Retry-After a poll of it gets (RFC 8555 §7.4).
        SubmittedMeanwhile meanwhile = new();
        using AcmeServerHarness harness = Harness().WithDatabaseInterceptor(meanwhile);
        meanwhile.Harness = harness;
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();
        meanwhile.Armed = true;

        AcmeResponse overtaken = await client.FinalizeAsync(
            order,
            CertificateSigningRequests.WithoutSubject(key, DnsName),
            TestContext.Current.CancellationToken);

        Assert.True(meanwhile.Written);
        Assert.Equal(HttpStatusCode.OK, overtaken.StatusCode);
        Assert.StartsWith("""{"status":"processing",""", overtaken.Body);
        Assert.Equal("3", overtaken.Header("Retry-After"));
        Assert.Equal(order.Location, overtaken.Location);
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
    }

    /// <summary>
    /// Once armed, writes another node's intent to submit the Order from a scope of its own just
    /// before the request writes its own, the way a finalization on a second node would land
    /// between this one's read and its save.
    /// </summary>
    private sealed class SubmittedMeanwhile : SaveChangesInterceptor
    {
        public AcmeServerHarness? Harness { get; set; }

        public bool Armed { get; set; }

        public bool Written { get; private set; }

        public override async ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default)
        {
            Order? submitting = eventData.Context!.ChangeTracker.Entries<Order>()
                .Where(entry => entry.Entity.Status is OrderStatus.Processing
                    && entry.Property(order => order.Status).OriginalValue is OrderStatus.Pending)
                .Select(entry => entry.Entity)
                .FirstOrDefault();

            if (Armed && submitting is not null)
            {
                Armed = false;
                await using AsyncServiceScope scope = Harness!.Services.CreateAsyncScope();
                OrderStore theirStore = scope.ServiceProvider.GetRequiredService<OrderStore>();
                Order theirs = (await theirStore.FindByIdAsync(submitting.Id, cancellationToken))!;
                theirs.BeginSubmission(submitting.CsrHash!, "CONTOSO-ISSUING-CA", Harness.Clock.GetUtcNow().UtcDateTime);
                Assert.True(await theirStore.TrySaveAsync(cancellationToken));
                Written = true;
            }

            return result;
        }
    }

    [Fact]
    public async Task An_Order_whose_Authorization_was_deactivated_after_it_became_ready_cannot_be_finalized()
    {
        // RFC 8555 §7.1.6: an Order whose Authorization is deactivated is invalid, so it is not
        // ready however it was before.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        AcmeResponse deactivated = await client.PostAsync(
            RawJson.Strings(order.Body, "authorizations").Single(),
            """{"status":"deactivated"}""",
            TestContext.Current.CancellationToken);
        using ECDsa key = CertificateSigningRequests.NewKey();

        AcmeResponse refused = await client.FinalizeAsync(
            order,
            CertificateSigningRequests.WithoutSubject(key, DnsName),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, deactivated.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Equal(NotReady("invalid"), refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
    }

    [Fact]
    public async Task An_Order_whose_reused_Authorization_expired_after_it_became_ready_cannot_be_finalized()
    {
        // The second Order reuses the first one's Authorization, so it is ready at once and lives
        // on after that Authorization expires: what is left to see is the expiry, not the Order's own.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        harness.Clock.Advance(TimeSpan.FromDays(6));
        AcmeResponse order = await client.NewOrderAsync(
            """{"identifiers":[{"type":"dns","value":"www.example.test"}]}""",
            TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromDays(1));
        using ECDsa key = CertificateSigningRequests.NewKey();

        AcmeResponse refused = await client.FinalizeAsync(
            order,
            CertificateSigningRequests.WithoutSubject(key, DnsName),
            TestContext.Current.CancellationToken);

        Assert.StartsWith("""{"status":"ready",""", order.Body);
        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Equal(NotReady("invalid"), refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
    }

    [Fact]
    public async Task A_CSR_repeating_an_Identifier_in_another_case_names_the_same_Identifier_and_is_forwarded_as_sent()
    {
        // DNS names compare case-insensitively (RFC 4343), so the CSR's set of names is the
        // Order's. The CSR reaches the Certification Authority untouched (ADR 0001).
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();
        byte[] csr = CertificateSigningRequests.WithoutSubject(key, DnsName, "WWW.Example.Test");

        AcmeResponse accepted = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.StartsWith("""{"status":"valid",""", accepted.Body);
        Assert.Equal(csr, Assert.Single(harness.CertificationAuthorityClient.Submissions).CertificateSigningRequestDer);
    }

    [Fact]
    public async Task A_CSR_naming_other_Identifiers_than_the_Order_is_refused_and_the_Order_stays_ready()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();

        AcmeResponse refused = await client.FinalizeAsync(
            order,
            CertificateSigningRequests.WithoutSubject(key, DnsName, "other.example.test"),
            TestContext.Current.CancellationToken);
        AcmeResponse accepted = await client.FinalizeAsync(
            order,
            CertificateSigningRequests.WithoutSubject(key, DnsName),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            BadCsr("The CSR names other.example.test, which the Order is not for. The subject alternative names must be exactly the Order's identifiers."),
            refused.Body);
        Assert.StartsWith("""{"status":"valid",""", accepted.Body);
        Assert.Single(harness.CertificationAuthorityClient.Submissions);
    }

    [Fact]
    public async Task A_CSR_naming_nothing_is_refused()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();

        AcmeResponse refused = await client.FinalizeAsync(
            order,
            CertificateSigningRequests.WithoutSubject(key),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            BadCsr("The CSR leaves out www.example.test, which the Order is for. The subject alternative names must be exactly the Order's identifiers."),
            refused.Body);
    }

    [Fact]
    public async Task A_CSR_naming_one_name_too_many_and_one_too_few_is_refused_naming_both()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(
            harness,
            TestContext.Current.CancellationToken,
            ("dns", DnsName),
            ("dns", "api.example.test"));
        using ECDsa key = CertificateSigningRequests.NewKey();

        AcmeResponse refused = await client.FinalizeAsync(
            order,
            CertificateSigningRequests.WithoutSubject(key, DnsName, "other.example.test"),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            BadCsr("The CSR names other.example.test, which the Order is not for, and leaves out api.example.test, which the Order is for. " +
                "The subject alternative names must be exactly the Order's identifiers."),
            refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
    }

    [Fact]
    public async Task A_CSR_naming_seven_names_too_many_is_refused_naming_five_in_the_CSR_s_order_and_the_count_of_the_rest()
    {
        // At most five names per list, each echoed to 64 characters, in the order the CSR carries
        // them; every name is in the Diagnostic Log, not in the problem document (#1149).
        using AcmeServerHarness harness = Harness().WithSetting("Logging:LogLevel:Default", "Information");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();
        string longName = new string('l', 63) + ".example.test";
        string[] extra = [longName, "g.example.test", "a.example.test", "f.example.test", "b.example.test", "e.example.test", "c.example.test"];

        AcmeResponse refused = await client.FinalizeAsync(
            order,
            CertificateSigningRequests.WithoutSubject(key, [DnsName, .. extra]),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            BadCsr($"The CSR names {longName[..64]}..., g.example.test, a.example.test, f.example.test, b.example.test and 2 more, " +
                "which the Order is not for. The subject alternative names must be exactly the Order's identifiers."),
            refused.Body);
        LogCaptureEntry line = Assert.Single(harness.Log.Entries, entry => entry.Message.Contains("the CSR names", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Information, line.Level);
        Assert.Contains(
            $"the CSR names a.example.test, b.example.test, c.example.test, e.example.test, f.example.test, g.example.test, {longName}, " +
                $"{DnsName} but the Order is for {DnsName}.",
            line.Message,
            StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_CSR_naming_exactly_five_names_too_many_is_refused_naming_all_five_and_no_count_of_the_rest()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();
        string[] extra = ["e.example.test", "a.example.test", "d.example.test", "b.example.test", "c.example.test"];

        AcmeResponse refused = await client.FinalizeAsync(
            order,
            CertificateSigningRequests.WithoutSubject(key, [DnsName, .. extra]),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            BadCsr("The CSR names e.example.test, a.example.test, d.example.test, b.example.test, c.example.test, " +
                "which the Order is not for. The subject alternative names must be exactly the Order's identifiers."),
            refused.Body);
    }

    [Fact]
    public async Task A_CSR_naming_nothing_is_logged_as_naming_no_identifier()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Logging:LogLevel:Default", "Information");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();

        AcmeResponse refused = await client.FinalizeAsync(
            order,
            CertificateSigningRequests.WithoutSubject(key),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        LogCaptureEntry line = Assert.Single(harness.Log.Entries, entry => entry.Message.Contains("the CSR names", StringComparison.Ordinal));
        Assert.Contains($"the CSR names no identifier but the Order is for {DnsName}.", line.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_CSR_naming_the_Identifier_only_in_the_common_name_is_refused_with_a_hint()
    {
        // RFC 8555 §7.4 allows it, but an Offline Template copies the CSR as it is, and
        // the certificate would come back without the name where it is looked for (ADR 0014).
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();

        AcmeResponse refused = await client.FinalizeAsync(
            order,
            CertificateSigningRequests.CommonNameOnly(key, DnsName),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            BadCsr("The CSR's common name 'www.example.test' is not among its subject alternative names. Every name must be a subject alternative name; the common name may repeat one of them or be left out."),
            refused.Body);
    }

    [Fact]
    public async Task A_CSR_repeating_the_first_name_as_common_name_is_accepted_because_simple_acme_sends_those()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();

        AcmeResponse accepted = await client.FinalizeAsync(
            order,
            CertificateSigningRequests.WithCommonName(key, DnsName),
            TestContext.Current.CancellationToken);

        Assert.StartsWith("""{"status":"valid",""", accepted.Body);
    }

    [Fact]
    public async Task A_CSR_whose_common_name_is_the_IP_Identifier_is_accepted()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("ip", "192.0.2.10"));
        using ECDsa key = CertificateSigningRequests.NewKey();

        AcmeResponse accepted = await client.FinalizeAsync(
            order,
            CertificateSigningRequests.WithCommonName(key, "192.0.2.10"),
            TestContext.Current.CancellationToken);

        Assert.StartsWith("""{"status":"valid",""", accepted.Body);
    }

    [Fact]
    public async Task A_common_name_that_is_not_a_name_at_all_is_refused()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();

        AcmeResponse refused = await client.FinalizeAsync(
            order,
            CertificateSigningRequests.WithSubject(key, "CN=Not a host name!", DnsName),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            BadCsr("The CSR's common name 'Not a host name!' is not among its subject alternative names. Every name must be a subject alternative name; the common name may repeat one of them or be left out."),
            refused.Body);
    }

    [Fact]
    public async Task A_subject_alternative_name_this_ACME_Server_cannot_certify_is_refused()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();

        AcmeResponse refused = await client.FinalizeAsync(
            order,
            CertificateSigningRequests.WithoutSubject(key, DnsName, "bad_name.example.test"),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            BadCsr("The CSR's subject alternative names include 'bad_name.example.test', which this ACME Server cannot certify: DNS name 'bad_name.example.test' contains a character other than letters, digits, hyphens and dots."),
            refused.Body);
    }

    [Fact]
    public async Task A_subject_alternative_name_of_a_kind_nobody_can_prove_control_of_is_refused()
    {
        // A user principal name in the CSR would be copied into the certificate by a
        // Offline Template (ADR 0001) without anyone having proven anything about it.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();

        AcmeResponse refused = await client.FinalizeAsync(
            order,
            CertificateSigningRequests.WithUserPrincipalName(key, "administrator@corp.example.test", DnsName),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            BadCsr("The CSR's subject alternative names include a name of a kind other than a DNS name or an IP address, which this ACME Server cannot certify."),
            refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
    }

    [Fact]
    public async Task The_Diagnostic_Log_records_the_object_identifiers_of_the_CSR_s_attributes()
    {
        // The lab reads this line to see which attributes real clients send (#1234).
        using AcmeServerHarness harness = Harness().WithSetting("Logging:LogLevel:Default", "Information");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();

        AcmeResponse accepted = await client.FinalizeAsync(
            order,
            CertificateSigningRequests.WithoutSubject(key, DnsName),
            TestContext.Current.CancellationToken);

        Assert.StartsWith("""{"status":"valid",""", accepted.Body);
        LogCaptureEntry line = Assert.Single(harness.Log.Entries, entry => entry.Message.Contains("request attributes", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Information, line.Level);
        Assert.Matches(
            @"^Finalizing Order \S+ of Account \S+ with CSR hash [0-9a-f]{64}: the CSR carries the request attributes 1\.2\.840\.113549\.1\.9\.14\.$",
            line.Message);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_CSR_built_with_the_Windows_enrollment_API_is_accepted_and_the_certificate_issued(bool rsa)
    {
        // CertEnroll adds the client information, operating system version and CSP attributes, which
        // the allowlist accepts so that a CSR built with the Windows API works (ADR 0087).
        // The key picks the template: an RSA key goes to the RSA template beside the default one.
        byte[] csr = rsa ? WindowsApiSigningRequests.Rsa2048 : WindowsApiSigningRequests.EcdsaP256;
        using AcmeServerHarness harness = Harness();
        harness.ActiveDirectory.Publish("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServerRsa").ForRsa());
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(
            harness,
            TestContext.Current.CancellationToken,
            [.. WindowsApiSigningRequests.Names.Select(name => ("dns", name))]);

        AcmeResponse accepted = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.StartsWith("""{"status":"valid",""", accepted.Body);
        Assert.Equal(csr, Assert.Single(harness.CertificationAuthorityClient.Submissions).CertificateSigningRequestDer);
    }

    [Fact]
    public async Task A_CSR_carrying_an_unaccepted_request_attribute_is_refused_before_the_Certification_Authority_is_called()
    {
        // The renewal certificate attribute: neither a measured client nor the Windows enrollment API
        // sends it to an ACME Server (ADR 0087).
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();
        byte[] csr = CertificateSigningRequests.Customised(
            key,
            request =>
            {
                AsnWriter value = new(AsnEncodingRules.DER);
                value.WriteNull();
                request.OtherRequestAttributes.Add(new AsnEncodedData("1.3.6.1.4.1.311.13.1", value.Encode()));
            },
            DnsName);

        AcmeResponse refused = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            BadCsr("The CSR carries the request attribute 1.3.6.1.4.1.311.13.1, which this ACME Server does not forward. Remove it; the profile decides what is issued. Of the attributes, only the extension request (1.2.840.113549.1.9.14) and those Windows' enrollment API adds are accepted."),
            refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
    }

    [Fact]
    public async Task The_Diagnostic_Log_records_a_CSR_carrying_no_attribute_as_none()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Logging:LogLevel:Default", "Information");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();

        AcmeResponse refused = await client.FinalizeAsync(
            order,
            CertificateSigningRequests.WithoutSubject(key),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        LogCaptureEntry line = Assert.Single(harness.Log.Entries, entry => entry.Message.Contains("request attributes", StringComparison.Ordinal));
        Assert.EndsWith(": the CSR carries the request attributes none.", line.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_CSR_carrying_a_name_value_pair_attribute_is_refused_before_the_Certification_Authority_is_called()
    {
        // The CA would read a SAN pair as a request attribute (ESC6 with EDITF_ATTRIBUTESUBJECTALTNAME2), ADR 0087.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();
        byte[] csr = CertificateSigningRequests.Customised(
            key,
            request =>
            {
                AsnWriter value = new(AsnEncodingRules.DER);
                using (value.PushSequence())
                {
                    value.WriteCharacterString(UniversalTagNumber.UTF8String, "SAN");
                    value.WriteCharacterString(UniversalTagNumber.UTF8String, "upn=administrator@corp.example.test");
                }

                request.OtherRequestAttributes.Add(new AsnEncodedData("1.3.6.1.4.1.311.13.2.1", value.Encode()));
            },
            DnsName);

        AcmeResponse refused = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            BadCsr("The CSR carries request attributes (name-value pairs), which this ACME Server does not forward: the Certification Authority would read them as instructions. Remove them; the profile decides what is issued."),
            refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
    }

    [Fact]
    public async Task A_CSR_carrying_a_Certificate_Template_extension_is_refused_before_the_Certification_Authority_is_called()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();
        byte[] csr = CertificateSigningRequests.Customised(
            key,
            request => request.CertificateExtensions.Add(new X509Extension("1.3.6.1.4.1.311.21.7", [0x30, 0x00], false)),
            DnsName);

        AcmeResponse refused = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            BadCsr("The CSR carries an extension that names how the Certification Authority issues the certificate, which this ACME Server does not forward. Remove it; the profile decides that."),
            refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
    }

    [Fact]
    public async Task A_CSR_carrying_the_security_identifier_extension_is_refused_before_the_Certification_Authority_is_called()
    {
        // The lab CA copied it into the certificate (#944): under strong certificate mapping it names the account.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();
        byte[] csr = CertificateSigningRequests.Customised(
            key,
            request => request.CertificateExtensions.Add(new X509Extension(
                "1.3.6.1.4.1.311.25.2",
                Convert.FromHexString("3024A022060A2B060104018237190201A0140412532D312D352D32312D302D302D302D353030"),
                false)),
            DnsName);

        AcmeResponse refused = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            BadCsr("The CSR carries the security identifier extension 1.3.6.1.4.1.311.25.2 (szOID_NTDS_CA_SECURITY_EXT), which this ACME Server does not forward: it names an account, and control of an account is nothing a Challenge proves. Remove it; only DNS names and IP addresses can be certified."),
            refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
    }

    [Fact]
    public async Task A_CSR_carrying_the_obsolete_subject_alternative_name_extension_is_refused_before_the_Certification_Authority_is_called()
    {
        // #958: a user principal name in 2.5.29.7, beside the proven DNS name in 2.5.29.17.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();
        SubjectAlternativeNameBuilder legacy = new();
        legacy.AddUserPrincipalName("administrator@corp.example.test");
        byte[] csr = CertificateSigningRequests.Customised(
            key,
            request => request.CertificateExtensions.Add(new X509Extension("2.5.29.7", legacy.Build().RawData, false)),
            DnsName);

        AcmeResponse refused = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            BadCsr("The CSR's subject alternative names include the obsolete extension 2.5.29.7 (szOID_SUBJECT_ALT_NAME), which Windows can read names from but this ACME Server does not: only the extension 2.5.29.17 may carry them."),
            refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
    }

    [Fact]
    public async Task A_CSR_carrying_extensions_in_the_Microsoft_certificate_extensions_attribute_is_refused_before_the_Certification_Authority_is_called()
    {
        // No check reads szOID_CERT_EXTENSIONS, so a template named there would reach the CA unchecked (ADR 0087).
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();
        byte[] csr = CertificateSigningRequests.Customised(
            key,
            request =>
            {
                AsnWriter extensions = new(AsnEncodingRules.DER);
                using (extensions.PushSequence())
                {
                    using (extensions.PushSequence())
                    {
                        extensions.WriteObjectIdentifier("1.3.6.1.4.1.311.21.7");
                        extensions.WriteOctetString([0x30, 0x00]);
                    }
                }

                request.OtherRequestAttributes.Add(new AsnEncodedData("1.3.6.1.4.1.311.2.1.14", extensions.Encode()));
            },
            DnsName);

        AcmeResponse refused = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            BadCsr("The CSR carries certificate extensions in the Microsoft attribute 1.3.6.1.4.1.311.2.1.14 (szOID_CERT_EXTENSIONS), which this ACME Server cannot check and does not forward. Put the extensions in the PKCS#9 extension request attribute (1.2.840.113549.1.9.14) instead."),
            refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
    }

    [Theory]
    [InlineData("{}", "The finalize request must carry the CSR in its 'csr' member.")]
    [InlineData("""{"csr":""}""", "The finalize request must carry the CSR in its 'csr' member.")]
    [InlineData("""{"csr":"not base64url!"}""", "The 'csr' member is not base64url. RFC 8555 §7.4 asks for the DER encoding, base64url with no padding.")]
    [InlineData("""{"csr":"MAA="}""", "The 'csr' member is not base64url. RFC 8555 §7.4 asks for the DER encoding, base64url with no padding.")]
    [InlineData("""{"csr":"MA A"}""", "The 'csr' member is not base64url. RFC 8555 §7.4 asks for the DER encoding, base64url with no padding.")]
    [InlineData("""{"csr":"MAA\n"}""", "The 'csr' member is not base64url. RFC 8555 §7.4 asks for the DER encoding, base64url with no padding.")]
    [InlineData("""{"csr":"\tMAA"}""", "The 'csr' member is not base64url. RFC 8555 §7.4 asks for the DER encoding, base64url with no padding.")]
    public async Task A_finalize_request_without_a_usable_csr_member_is_refused(string payload, string detail)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));

        AcmeResponse refused = await client.PostAsync(RawJson.Text(order.Body, "finalize"), payload, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(BadCsr(detail), refused.Body);
    }

    [Theory]
    [InlineData("=")]
    [InlineData("\n")]
    public async Task A_signature_that_is_not_base64url_as_RFC_7515_writes_it_is_refused(string appended)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();

        AcmeResponse response = await client.PostAsync(
            RawJson.Text(order.Body, "finalize"),
            CertificateSigningRequests.Payload(CertificateSigningRequests.WithoutSubject(key, DnsName)),
            TestContext.Current.CancellationToken,
            request => request.EditEnvelope = envelope => envelope["signature"] = envelope["signature"]!.GetValue<string>() + appended);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
    }

    [Fact]
    public async Task A_CSR_that_cannot_be_read_or_whose_signature_does_not_verify_is_refused()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Logging:LogLevel:Default", "Information");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();
        byte[] tampered = CertificateSigningRequests.WithoutSubject(key, DnsName);
        tampered[^1] ^= 0x01;

        AcmeResponse garbage = await client.FinalizeAsync(order, [0x30, 0x00], TestContext.Current.CancellationToken);
        AcmeResponse forged = await client.FinalizeAsync(order, tampered, TestContext.Current.CancellationToken);

        // The platform's words stay out of the problem document and go to the Diagnostic Log (ADR 0086).
        const string refusal =
            """{"type":"urn:ietf:params:acme:error:badCSR","detail":"The CSR could not be read, or its signature does not verify.","status":400}""";
        Assert.Equal(HttpStatusCode.BadRequest, garbage.StatusCode);
        Assert.Equal(refusal, garbage.Body);
        Assert.Equal(HttpStatusCode.BadRequest, forged.StatusCode);
        Assert.Equal(refusal, forged.Body);
        Assert.Equal(
            2,
            harness.Log.Entries.Count(entry =>
                entry.Message.Contains("urn:ietf:params:acme:error:badCSR: The CSR could not be read", StringComparison.Ordinal)
                && entry.Exception is not null
                && entry.Exception.Contains(nameof(System.Security.Cryptography.CryptographicException), StringComparison.Ordinal)));
    }

    [Fact]
    public async Task A_CSR_whose_subject_alternative_names_have_bytes_after_them_is_refused_before_the_Certification_Authority()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();
        CertificateRequest request = new(new X500DistinguishedName(string.Empty), key, HashAlgorithmName.SHA256);
        // SEQUENCE { dNSName www.example.test }, then an empty OCTET STRING after it.
        request.CertificateExtensions.Add(new X509Extension("2.5.29.17", Convert.FromBase64String("MBKCEHd3dy5leGFtcGxlLnRlc3QEAA=="), false));

        AcmeResponse refused = await client.FinalizeAsync(order, request.CreateSigningRequest(), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(BadCsr("The CSR's subject alternative names extension is not valid DER."), refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
    }

    [Fact]
    public async Task A_CSR_whose_extended_key_usage_extension_is_not_DER_is_badCSR_not_a_server_error()
    {
        // #997: an object identifier whose length runs past the SEQUENCE around it.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();
        byte[] csr = CertificateSigningRequests.Customised(
            key,
            request => request.CertificateExtensions.Add(new X509Extension("2.5.29.37", [0x30, 0x03, 0x06, 0x05, 0x2B], false)),
            DnsName);

        AcmeResponse refused = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(BadCsr("The CSR's extended key usage extension is not valid DER."), refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
    }

    [Theory]
    [InlineData("1.2.840.113549.1.1.4")]
    [InlineData("1.2.3.4")]
    public async Task A_CSR_signed_with_an_algorithm_the_platform_does_not_know_is_badCSR_not_a_server_error(string oid)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using RSA key = CertificateSigningRequests.NewRsaKey();
        byte[] csr = CertificateSigningRequests.WithSignatureAlgorithm(key, oid, DnsName);

        AcmeResponse refused = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            BadCsr(
                $"The CSR is signed with an algorithm the ACME Server cannot verify ({oid}); " +
                "sign it with SHA-256 or stronger and RSA PKCS#1 v1.5, RSA-PSS or ECDSA."),
            refused.Body);
    }

    [Fact]
    public async Task A_CSR_for_an_RSA_key_with_public_exponent_1_is_refused_before_the_Certification_Authority_is_called()
    {
        // #1013: with e = 1 the signature is the padded hash itself, so it verifies although anyone
        // could have made it, and a certificate for that key would let anyone sign as its subject.
        // The template accepts RSA 2048, so nothing but the key itself stops the submission.
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServerRsa").ForRsa());
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using RSA key = CertificateSigningRequests.NewRsaKey();

        AcmeResponse refused = await client.FinalizeAsync(order, CertificateSigningRequests.WithRsaExponentOne(key, DnsName), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            BadCsr("The CSR's public key is not a well-formed key of its algorithm. The RSA public exponent must be at least 3."),
            refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
    }

    [Theory]
    // A subject that is DER, whose PrintableString value holds '|', which PrintableString does not
    // allow: in the common name, and in a component after it.
    [InlineData("2.5.4.3")]
    [InlineData("2.5.4.10")]
    public async Task A_subject_value_that_is_not_a_valid_string_of_its_type_is_badCSR_not_a_server_error(string oid)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        AsnWriter name = new(AsnEncodingRules.DER);

        using (name.PushSequence())
        {
            using (name.PushSetOf())
            using (name.PushSequence())
            {
                name.WriteObjectIdentifier("2.5.4.3");
                name.WriteCharacterString(UniversalTagNumber.UTF8String, DnsName);
            }

            using (name.PushSetOf())
            using (name.PushSequence())
            {
                name.WriteObjectIdentifier(oid);
                name.WriteEncodedValue([0x13, 0x07, .. "Con|oso"u8]);
            }
        }

        using ECDsa key = CertificateSigningRequests.NewKey();
        byte[] csr = CertificateSigningRequests.WithSubject(key, new X500DistinguishedName(name.Encode()), DnsName);

        AcmeResponse refused = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(BadCsr("The CSR's subject is not a well-formed distinguished name."), refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
    }

    [Fact]
    public async Task Another_Account_cannot_finalize_the_Order_and_an_unknown_Order_is_404()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using AcmeTestClient other = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await other.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();
        byte[] csr = CertificateSigningRequests.WithoutSubject(key, DnsName);
        string unknown = $"{AcmeServerHarness.BaseUrl}/acme/order/00000000000000000000000000000000/finalize";

        AcmeResponse refused = await other.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);
        AcmeResponse missing = await client.PostAsync(unknown, CertificateSigningRequests.Payload(csr), TestContext.Current.CancellationToken);
        AcmeResponse badNonce = await client.PostAsync(
            RawJson.Text(order.Body, "finalize"),
            CertificateSigningRequests.Payload(csr),
            TestContext.Current.CancellationToken,
            request => request.Nonce = "00000000000000000000000000000000");

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:unauthorized","detail":"This Order belongs to another Account.","status":403}""",
            refused.Body);
        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
        Assert.Equal(
            $$"""{"type":"https://docs.tamemycerts.com/acme-server/problems/resourceNotFound","detail":"There is no Order at '{{AcmeServerHarness.BaseUrl}}/acme/order/00000000000000000000000000000000'.","status":404}""",
            missing.Body);
        Assert.Contains("\"type\":\"urn:ietf:params:acme:error:badNonce\"", badNonce.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
    }
}
