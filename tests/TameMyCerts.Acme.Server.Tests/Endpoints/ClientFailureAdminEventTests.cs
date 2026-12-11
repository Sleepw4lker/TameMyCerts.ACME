using System.Net;
using System.Security.Cryptography;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// A client that keeps failing reaches the Admin channel through the ACME protocol itself: three
/// terminal Authorization failures, or three denials by the Certification Authority, in a row, with
/// the address the Account's last request came from; cleared by the next success (ADR 0009).
/// </summary>
public sealed class ClientFailureAdminEventTests
{
    private const string CertificationAuthority = "CONTOSO-ISSUING-CA";
    private const string CertificateTemplate = "AcmeWebServer";
    private const string DnsName = "www.example.test";

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness()
            .WithCertificationAuthority(CertificationAuthority, new CertificateTemplateSpec(CertificateTemplate))
            .WithList("Acme:Validation:RetryDelays");

    /// <summary>Places an Order for the name, answers its http-01 Challenge without publishing anything, and lets it fail.</summary>
    private static async Task FailAsync(AcmeServerHarness harness, AcmeTestClient client, string dnsName)
    {
        await client.StartHttpChallengeAsync(dnsName, TestContext.Current.CancellationToken);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromMinutes(1));
    }

    [Fact]
    public async Task Three_failed_Authorizations_in_a_row_for_one_name_are_a_condition_that_the_next_success_clears()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        await FailAsync(harness, client, DnsName);
        await FailAsync(harness, client, DnsName);
        Assert.Empty(harness.AdminEventSink.Written);

        await FailAsync(harness, client, DnsName);

        AdminEvent failing = Assert.Single(harness.AdminEventSink.Of(AdminEvents.ValidationFailing));
        Assert.Equal(client.AccountId, failing.Field(AdminFieldNames.AccountId));
        Assert.Equal(client.Key.Thumbprint, failing.Field(AdminFieldNames.AccountThumbprint));
        Assert.Equal("203.0.113.10", failing.Field(AdminFieldNames.SourceAddress));
        Assert.Equal("dns:www.example.test", failing.Field(AdminFieldNames.Identifier));
        Assert.Equal("http-01", failing.Field(AdminFieldNames.ChallengeType));
        Assert.Equal("3", failing.Field(AdminFieldNames.ConsecutiveFailures));
        Assert.Equal("2026-03-01T12:00:00Z", failing.Field(AdminFieldNames.Since));
        Assert.StartsWith("urn:ietf:params:acme:error:", failing.Field(AdminFieldNames.ErrorType));

        await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));

        AdminEvent cleared = Assert.Single(harness.AdminEventSink.Of(AdminEvents.ClientFailureCleared));
        Assert.Equal(failing.Condition, cleared.Condition);
        Assert.Equal("Succeeded", cleared.Field(AdminFieldNames.Resolution));
    }

    [Theory]
    [InlineData("::ffff:192.0.2.10", "192.0.2.10")]
    [InlineData("2001:db8::10", "2001:db8::10")]
    public async Task The_source_address_is_an_IPv4_client_as_IPv4_and_an_IPv6_client_as_it_is(string remote, string recorded)
    {
        using AcmeServerHarness harness = Harness();
        harness.RemoteIpAddress = IPAddress.Parse(remote);
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        await FailAsync(harness, client, DnsName);
        await FailAsync(harness, client, DnsName);
        await FailAsync(harness, client, DnsName);

        AdminEvent failing = Assert.Single(harness.AdminEventSink.Of(AdminEvents.ValidationFailing));
        Assert.Equal(recorded, failing.Field(AdminFieldNames.SourceAddress));
    }

    [Fact]
    public async Task Deactivating_the_Account_clears_its_condition()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        for (int attempt = 0; attempt < ClientFailureMonitor.FailuresInARow; attempt++)
        {
            await FailAsync(harness, client, DnsName);
        }

        AdminEvent failing = Assert.Single(harness.AdminEventSink.Of(AdminEvents.ValidationFailing));

        AcmeResponse deactivated = await client.PostAsync(client.AccountUrl!, """{"status":"deactivated"}""", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, deactivated.StatusCode);
        AdminEvent cleared = Assert.Single(harness.AdminEventSink.Of(AdminEvents.ClientFailureCleared));
        Assert.Equal(failing.Condition, cleared.Condition);
        Assert.Equal("AccountDeactivated", cleared.Field(AdminFieldNames.Resolution));
    }

    [Fact]
    public async Task A_condition_with_no_new_failure_for_thirty_days_is_cleared_by_the_background_cycle()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        for (int attempt = 0; attempt < ClientFailureMonitor.FailuresInARow; attempt++)
        {
            await FailAsync(harness, client, DnsName);
        }

        AdminEvent failing = Assert.Single(harness.AdminEventSink.Of(AdminEvents.ValidationFailing));

        harness.Clock.Advance(ClientFailureMonitor.ForgetAfter);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        AdminEvent cleared = Assert.Single(harness.AdminEventSink.Of(AdminEvents.ClientFailureCleared));
        Assert.Equal(failing.Condition, cleared.Condition);
        Assert.Equal("NoLongerSeen", cleared.Field(AdminFieldNames.Resolution));
    }

    [Fact]
    public async Task A_name_that_leads_where_the_address_policy_refuses_is_written_as_a_refused_Validation_Target()
    {
        using AcmeServerHarness harness = Harness();
        harness.AddressResolver.Addresses["loopback.example.test"] = [IPAddress.Loopback];
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        for (int attempt = 0; attempt < ClientFailureMonitor.FailuresInARow; attempt++)
        {
            await FailAsync(harness, client, "loopback.example.test");
        }

        AdminEvent refused = Assert.Single(harness.AdminEventSink.Of(AdminEvents.ValidationTargetRefused));
        Assert.Equal("dns:loopback.example.test", refused.Field(AdminFieldNames.Identifier));
        Assert.Contains("127.0.0.1", refused.Field(AdminFieldNames.ErrorDetail));
    }

    [Fact]
    public async Task Three_denials_in_a_row_for_one_template_are_a_condition_that_the_next_certificate_clears()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        for (int attempt = 0; attempt < ClientFailureMonitor.FailuresInARow; attempt++)
        {
            AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
            harness.CertificationAuthorityClient.NextResult = CertificateSubmissionResult.Denied(4712 + attempt, "Denied by Policy Module", lastStatus: 0);
            await client.FinalizeAsync(order, CertificateSigningRequests.WithoutSubject(key, DnsName), TestContext.Current.CancellationToken);
        }

        AdminEvent denying = Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificationAuthorityDenying));
        Assert.Equal(CertificationAuthority, denying.Field(AdminFieldNames.CertificationAuthority));
        Assert.Equal(CertificateTemplate, denying.Field(AdminFieldNames.CertificateTemplate));
        Assert.Equal("Denied by Policy Module", denying.Field(AdminFieldNames.Reason));
        Assert.Equal("203.0.113.10", denying.Field(AdminFieldNames.SourceAddress));

        AcmeResponse issued = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        AcmeResponse finalized = await client.FinalizeAsync(issued, CertificateSigningRequests.WithoutSubject(key, DnsName), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        AdminEvent cleared = Assert.Single(harness.AdminEventSink.Of(AdminEvents.ClientFailureCleared));
        Assert.Equal(denying.Condition, cleared.Condition);
        Assert.Equal(CertificateTemplate, cleared.Field(AdminFieldNames.CertificateTemplate));
        Assert.Equal("Succeeded", cleared.Field(AdminFieldNames.Resolution));
    }

    [Theory]
    [InlineData(unchecked((int)0x8009480B))] // A refused Request Agent Signature: the ACME Server signed (6068).
    [InlineData(unchecked((int)0x80094800))] // CERTSRV_E_UNSUPPORTED_CERT_TYPE: no client can cause it (6062).
    [InlineData(unchecked((int)0x80094011))] // CERTSRV_E_ENROLL_DENIED: no client can cause it (6062).
    public async Task Three_denials_no_client_can_cause_are_not_a_condition_of_the_client(int lastStatus)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        for (int attempt = 0; attempt < ClientFailureMonitor.FailuresInARow; attempt++)
        {
            AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
            harness.CertificationAuthorityClient.NextResult = CertificateSubmissionResult.Denied(4712 + attempt, "Denied by Policy Module", lastStatus);
            AcmeResponse finalized = await client.FinalizeAsync(order, CertificateSigningRequests.WithoutSubject(key, DnsName), TestContext.Current.CancellationToken);
            Assert.Equal(HttpStatusCode.Forbidden, finalized.StatusCode);
        }

        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.CertificationAuthorityDenying));
    }
}
