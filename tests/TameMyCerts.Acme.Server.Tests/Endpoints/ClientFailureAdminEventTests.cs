using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// A client that keeps failing reaches the Admin channel through the ACME protocol itself: as many
/// terminal Authorization failures, or denials by the Certification Authority, in a row as
/// <c>Acme:AdminEvents:ClientFailuresInARow</c> says, with the address the Account's last request
/// came from; cleared by the next success (ADR 0009, ADR 0125). The tests of a row set it to three.
/// </summary>
public sealed class ClientFailureAdminEventTests
{
    private const string CertificationAuthority = "CONTOSO-ISSUING-CA";
    private const string CertificateTemplate = "AcmeWebServer";
    private const string DnsName = "www.example.test";
    private const string Threshold = "Acme:AdminEvents:ClientFailuresInARow";
    private const int FailuresInARow = 3;

    private static AcmeServerHarness Harness() =>
        DefaultHarness().WithSetting(Threshold, FailuresInARow.ToString(CultureInfo.InvariantCulture));

    /// <summary>The harness at the shipped threshold, the first failure.</summary>
    private static AcmeServerHarness DefaultHarness() =>
        new AcmeServerHarness()
            .WithCertificationAuthority(CertificationAuthority, new CertificateTemplateSpec(CertificateTemplate))
            .WithList("Acme:Validation:RetryDelays");

    /// <summary>Places an Order for the name, has the Certification Authority deny its finalize, and returns the answer.</summary>
    private static async Task<AcmeResponse> DenyAsync(AcmeServerHarness harness, AcmeTestClient client, ECDsa key, int requestId)
    {
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        harness.CertificationAuthorityClient.NextResult = CertificateSubmissionResult.Denied(requestId, "Denied by Policy Module", lastStatus: 0);

        return await client.FinalizeAsync(order, CertificateSigningRequests.WithoutSubject(key, DnsName), TestContext.Current.CancellationToken);
    }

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

        for (int attempt = 0; attempt < FailuresInARow; attempt++)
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

        for (int attempt = 0; attempt < FailuresInARow; attempt++)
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

        for (int attempt = 0; attempt < FailuresInARow; attempt++)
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

        for (int attempt = 0; attempt < FailuresInARow; attempt++)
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

        for (int attempt = 0; attempt < FailuresInARow; attempt++)
        {
            AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
            harness.CertificationAuthorityClient.NextResult = CertificateSubmissionResult.Denied(4712 + attempt, "Denied by Policy Module", lastStatus);
            AcmeResponse finalized = await client.FinalizeAsync(order, CertificateSigningRequests.WithoutSubject(key, DnsName), TestContext.Current.CancellationToken);
            Assert.Equal(HttpStatusCode.Forbidden, finalized.StatusCode);
        }

        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.CertificationAuthorityDenying));
    }

    [Fact]
    public async Task At_the_shipped_threshold_the_first_failed_Authorization_is_a_condition()
    {
        using AcmeServerHarness harness = DefaultHarness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        await FailAsync(harness, client, DnsName);

        AdminEvent failing = Assert.Single(harness.AdminEventSink.Of(AdminEvents.ValidationFailing));
        Assert.Equal("dns:www.example.test", failing.Field(AdminFieldNames.Identifier));
        Assert.Equal("1", failing.Field(AdminFieldNames.ConsecutiveFailures));
    }

    [Fact]
    public async Task At_the_shipped_threshold_the_first_refused_Validation_Target_is_a_condition()
    {
        using AcmeServerHarness harness = DefaultHarness();
        harness.AddressResolver.Addresses["loopback.example.test"] = [IPAddress.Loopback];
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        await FailAsync(harness, client, "loopback.example.test");

        AdminEvent refused = Assert.Single(harness.AdminEventSink.Of(AdminEvents.ValidationTargetRefused));
        Assert.Equal("1", refused.Field(AdminFieldNames.ConsecutiveFailures));
    }

    [Fact]
    public async Task At_the_shipped_threshold_the_first_denial_is_a_condition()
    {
        using AcmeServerHarness harness = DefaultHarness();
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        await DenyAsync(harness, client, key, 4712);

        AdminEvent denying = Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificationAuthorityDenying));
        Assert.Equal(CertificateTemplate, denying.Field(AdminFieldNames.CertificateTemplate));
        Assert.Equal("1", denying.Field(AdminFieldNames.ConsecutiveFailures));
    }

    [Fact]
    public async Task Three_denials_in_a_row_are_a_condition_at_the_third_and_not_before()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        await DenyAsync(harness, client, key, 4712);
        await DenyAsync(harness, client, key, 4713);
        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.CertificationAuthorityDenying));

        await DenyAsync(harness, client, key, 4714);

        Assert.Equal("3", Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificationAuthorityDenying)).Field(AdminFieldNames.ConsecutiveFailures));
    }

    [Fact]
    public async Task A_lower_threshold_loaded_between_failures_applies_at_the_next_failure_and_raises_nothing_before_it()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await FailAsync(harness, client, DnsName);
        await FailAsync(harness, client, DnsName);

        harness.ReloadConfiguration(Threshold, "1");
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.ValidationFailing));

        await FailAsync(harness, client, DnsName);

        Assert.Equal("3", Assert.Single(harness.AdminEventSink.Of(AdminEvents.ValidationFailing)).Field(AdminFieldNames.ConsecutiveFailures));
    }

    [Fact]
    public async Task A_higher_threshold_loaded_after_a_condition_was_raised_leaves_it_raised_until_the_next_success()
    {
        using AcmeServerHarness harness = DefaultHarness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await FailAsync(harness, client, DnsName);

        harness.ReloadConfiguration(Threshold, "10");
        await FailAsync(harness, client, DnsName);

        Assert.Single(harness.AdminEventSink.Of(AdminEvents.ValidationFailing));
        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.ClientFailureCleared));

        await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));

        Assert.Equal("Succeeded", Assert.Single(harness.AdminEventSink.Of(AdminEvents.ClientFailureCleared)).Field(AdminFieldNames.Resolution));
    }

    [Theory]
    [InlineData("0")]
    [InlineData("11")]
    public async Task A_threshold_outside_one_to_ten_is_refused_on_a_reload_and_the_previous_one_stays_in_force(string value)
    {
        // The previous threshold is three, so that the failures tell it from either value refused:
        // a 0 in force would raise at the first failure, an 11 not at the third.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        harness.ReloadConfiguration(Threshold, value);

        AuditEvent rejected = harness.AuditSink.One(AuditEvents.ConfigurationReloadRejected);
        Assert.Equal("Acme:AdminEvents", rejected.Field(AuditFieldNames.Section));
        Assert.StartsWith($"Acme:AdminEvents:ClientFailuresInARow ({value}) must be between 1 and 10", rejected.Field(AuditFieldNames.Failures), StringComparison.Ordinal);

        await FailAsync(harness, client, DnsName);
        await FailAsync(harness, client, DnsName);

        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.ValidationFailing));

        await FailAsync(harness, client, DnsName);

        Assert.Equal("3", Assert.Single(harness.AdminEventSink.Of(AdminEvents.ValidationFailing)).Field(AdminFieldNames.ConsecutiveFailures));
    }
}
