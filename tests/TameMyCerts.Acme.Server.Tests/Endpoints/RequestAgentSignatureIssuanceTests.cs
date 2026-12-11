using System.Net;
using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// Issuance through a Certificate Template whose issuance requirements demand an authorized
/// signature. Nothing is configured: the template says it needs one, and the ACME Server signs
/// (ADR 0042).
/// </summary>
public sealed class RequestAgentSignatureIssuanceTests
{
    private const string DnsName = "www.example.test";
    private const string Agent = RequestAgentCertificateSelection.CertificateRequestAgentPolicy;

    private static AcmeServerHarness Harness(
        int signatureCount = 1,
        IReadOnlyList<string>? policies = null,
        IReadOnlyList<string>? issuancePolicies = null)
    {
        AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer")
            {
                MajorRevision = 3,
                RequestAgentSignatureCount = signatureCount,
                RequestAgentApplicationPolicies = policies is null
                    ? null
                    : [$"msPKI-Asymmetric-Algorithm`PZPWSTR`ECDSA_P256`msPKI-RA-Application-Policies`PZPWSTR`{string.Join(",", policies)}`"],
                RequestAgentIssuancePolicies = issuancePolicies ?? [],
            });

        return harness;
    }

    private static async Task<(AcmeResponse Order, byte[] Csr)> ReadyOrderAsync(
        AcmeServerHarness harness,
        AcmeTestClient client,
        CancellationToken cancellationToken)
    {
        await client.RegisterAsync(cancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, cancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();

        return (order, CertificateSigningRequests.WithoutSubject(key, DnsName));
    }

    [Fact]
    public async Task A_submission_against_such_a_template_names_the_Request_Agent_Certificate_that_signs_it()
    {
        using AcmeServerHarness harness = Harness();
        harness.RequestAgentCertificates.Add("AGENTTHUMB", harness.Clock.GetUtcNow().UtcDateTime);
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);

        AcmeResponse finalized = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);

        CertificateSubmission submission = Assert.Single(harness.CertificationAuthorityClient.Submissions);
        FakeRequestAgentCertificateStore.SignedRequest signed = Assert.Single(harness.RequestAgentCertificates.SignedRequests);
        Assert.Equal("AGENTTHUMB", signed.Thumbprint);
        Assert.Equal(harness.RequestAgentCertificates.Signature, submission.RequestAgentSignedRequest);

        // The client's request is still forwarded byte for byte; the signature wraps it (ADR 0001).
        Assert.Equal(csr, signed.CertificateSigningRequestDer);
        Assert.Equal(csr, submission.CertificateSigningRequestDer);
    }

    [Fact]
    public async Task The_issuance_Audit_Event_records_which_Request_Agent_Certificate_signed()
    {
        using AcmeServerHarness harness = Harness();
        harness.RequestAgentCertificates.Add("AGENTTHUMB", harness.Clock.GetUtcNow().UtcDateTime);
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);

        await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.Equal(
            "AGENTTHUMB",
            Assert.Single(harness.AuditSink.Of(AuditEvents.CertificateIssued))
                .Field(AuditFieldNames.RequestAgentCertificateThumbprint));
    }

    [Fact]
    public async Task A_template_demanding_no_signature_submits_the_bare_request_and_audits_an_empty_thumbprint()
    {
        // A certificate sitting in the store must not start appearing on submissions that never
        // needed one.
        using AcmeServerHarness harness = Harness(signatureCount: 0);
        harness.RequestAgentCertificates.Add("AGENTTHUMB", harness.Clock.GetUtcNow().UtcDateTime);
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);

        await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.Null(Assert.Single(harness.CertificationAuthorityClient.Submissions).RequestAgentSignedRequest);
        Assert.Empty(harness.RequestAgentCertificates.SignedRequests);
        Assert.Equal(
            "",
            Assert.Single(harness.AuditSink.Of(AuditEvents.CertificateIssued))
                .Field(AuditFieldNames.RequestAgentCertificateThumbprint));
    }

    [Fact]
    public async Task The_certificate_chosen_is_the_one_carrying_the_application_policies_the_template_demands()
    {
        const string serverAuthentication = "1.3.6.1.5.5.7.3.1";

        using AcmeServerHarness harness = Harness(policies: [$"{Agent},{serverAuthentication}"]);
        DateTime now = harness.Clock.GetUtcNow().UtcDateTime;

        // The newer certificate does not carry Server Authentication, so it cannot sign for this
        // template however new it is.
        harness.RequestAgentCertificates.Add("QUALIFIED", now, [Agent, serverAuthentication]);
        harness.RequestAgentCertificates.Add("NEWER", now.AddHours(1), [Agent]);

        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);

        await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.Single(harness.CertificationAuthorityClient.Submissions);
        Assert.Equal("QUALIFIED", Assert.Single(harness.RequestAgentCertificates.SignedRequests).Thumbprint);
    }

    [Fact]
    public async Task The_certificate_chosen_is_the_one_carrying_the_issuance_policies_the_template_demands()
    {
        const string highAssurance = "1.3.6.1.4.1.311.21.8.1.2.3.4.5.6.402";

        using AcmeServerHarness harness = Harness(issuancePolicies: [highAssurance]);
        DateTime now = harness.Clock.GetUtcNow().UtcDateTime;

        // The newer certificate was issued under no issuance policy, so the Certification
        // Authority would reject its signature (CERTSRV_E_SIGNATURE_REJECTED) however new it is.
        harness.RequestAgentCertificates.Add("QUALIFIED", now, issuancePolicies: [highAssurance]);
        harness.RequestAgentCertificates.Add("NEWER", now.AddHours(1));

        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);

        await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.Single(harness.CertificationAuthorityClient.Submissions);
        Assert.Equal("QUALIFIED", Assert.Single(harness.RequestAgentCertificates.SignedRequests).Thumbprint);
    }

    [Fact]
    public async Task A_refusal_over_the_signature_tells_the_client_what_the_CA_said_and_where_to_look_and_the_explanation_goes_to_the_Diagnostic_Log()
    {
        using AcmeServerHarness harness = Harness();
        harness.RequestAgentCertificates.Add("AGENTTHUMB", harness.Clock.GetUtcNow().UtcDateTime);
        harness.CertificationAuthorityClient.NextResult = CertificateSubmissionResult.Denied(
            4712,
            "Denied by Policy Module",
            unchecked((int)0x8009480B));

        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);

        AcmeResponse finalized = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, finalized.StatusCode);
        Assert.Contains("https://docs.tamemycerts.com/acme-server/problems/certificationAuthorityDenied", finalized.Body);
        Assert.Contains("Denied by Policy Module", finalized.Body);
        Assert.Contains("Your PKI administrators find the reason in the ACME Server's Diagnostic Log.", finalized.Body);
        Assert.DoesNotContain("Request Agent", finalized.Body);
        Assert.DoesNotContain("Certificate Template", finalized.Body);

        // The explanation is for the administrators, in the terms of the PKI, with the Order it belongs to.
        LogCaptureEntry entry = Assert.Single(
            harness.Log.Entries,
            e => e.Message.Contains("does not carry the policies the Certificate Template requires", StringComparison.Ordinal));
        string orderId = order.Location![(order.Location!.LastIndexOf('/') + 1)..];
        Assert.Contains($"Order {orderId} of Account {client.AccountId}", entry.Message);
    }

    [Fact]
    public async Task A_Request_Agent_Certificate_that_cannot_sign_leaves_the_Order_ready_and_every_Certification_Authority_as_it_was()
    {
        // The certificate discovery resolved has left the store since, as an autoenrolled renewal
        // that archives it makes it do. Nothing reaches a Certification Authority, so none of them
        // is marked unreachable, and the client may send the same finalize again.
        using AcmeServerHarness harness = Harness();
        harness.RequestAgentCertificates.Add("AGENTTHUMB", harness.Clock.GetUtcNow().UtcDateTime);
        harness.RequestAgentCertificates.SignFailure = new InvalidOperationException(
            "The Request Agent Certificate AGENTTHUMB is no longer in the local machine's personal store.");
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);

        AcmeResponse finalized = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);
        AcmeResponse polled = await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, finalized.StatusCode);
        Assert.Equal("60", finalized.Header("Retry-After"));
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:serverInternal","detail":"This ACME Server could not prepare the request for the Certification Authority. An administrator of this ACME Server can see the cause in its Readiness Report and Diagnostic Log. The Order is still ready; send the same finalize request again. Retry after 60 seconds.","status":503}""",
            finalized.Body);
        Assert.DoesNotContain("AGENTTHUMB", finalized.Body);
        Assert.StartsWith("""{"status":"ready",""", polled.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
        Assert.False(harness.Services.GetRequiredService<CertificationAuthorityReachabilityMonitor>().IsKnownUnreachable("CONTOSO-ISSUING-CA"));
        Assert.Empty(harness.AuditSink.Of(AuditEvents.CertificationAuthorityUnreachable));

        // The administrator is told which certificate and why.
        string orderId = order.Location![(order.Location!.LastIndexOf('/') + 1)..];
        LogCaptureEntry entry = Assert.Single(harness.Log.Entries, e => e.Message.Contains("could not sign the request", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Error, entry.Level);
        Assert.Contains($"Order {orderId}", entry.Message);
        Assert.Contains("Request Agent Certificate AGENTTHUMB: The Request Agent Certificate AGENTTHUMB is no longer", entry.Message);
    }

    [Fact]
    public async Task Finalizes_that_cannot_sign_bring_one_discovery_refresh_forward_which_finds_the_renewed_certificate()
    {
        using AcmeServerHarness harness = Harness();
        DateTime now = harness.Clock.GetUtcNow().UtcDateTime;
        harness.RequestAgentCertificates.Add("AGENTTHUMB", now);
        harness.RequestAgentCertificates.SignFailure = new InvalidOperationException("The certificate is no longer in the store.");
        List<AcmeTestClient> clients = [new(harness), new(harness), new(harness)];
        List<(AcmeResponse Order, byte[] Csr)> orders = [];

        foreach (AcmeTestClient client in clients)
        {
            orders.Add(await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken));
        }

        // Within the refresh interval, a discovery cycle reads nothing.
        int reads = harness.ActiveDirectory.Reads;
        await harness.RunDiscoveryCycleAsync(TestContext.Current.CancellationToken);
        Assert.Equal(reads, harness.ActiveDirectory.Reads);

        // One after another between two cycles: the fast suite's one database connection cannot
        // serve them in parallel, and what is counted is the failures before the next cycle.
        for (int i = 0; i < clients.Count; i++)
        {
            AcmeResponse refused = await clients[i].FinalizeAsync(orders[i].Order, orders[i].Csr, TestContext.Current.CancellationToken);

            Assert.Equal(HttpStatusCode.ServiceUnavailable, refused.StatusCode);
        }

        // The renewal is in the store by now. The next cycle reads the directory and the store
        // once for every failure before it, and the cycle after that reads nothing.
        harness.RequestAgentCertificates.Candidates.Clear();
        harness.RequestAgentCertificates.Add("RENEWED", now.AddMinutes(1));
        harness.RequestAgentCertificates.SignFailure = null;
        await harness.RunDiscoveryCycleAsync(TestContext.Current.CancellationToken);
        await harness.RunDiscoveryCycleAsync(TestContext.Current.CancellationToken);

        Assert.Equal(reads + 1, harness.ActiveDirectory.Reads);

        AcmeResponse finalized = await clients[0].FinalizeAsync(orders[0].Order, orders[0].Csr, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        Assert.Equal("RENEWED", harness.RequestAgentCertificates.SignedRequests[^1].Thumbprint);

        foreach (AcmeTestClient client in clients)
        {
            client.Dispose();
        }
    }
}
