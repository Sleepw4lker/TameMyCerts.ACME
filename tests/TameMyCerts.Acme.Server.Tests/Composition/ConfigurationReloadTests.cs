using System.Net;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Configuration.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Server.Issuance;
using TameMyCerts.Acme.Server.Revocation;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Validation;

namespace TameMyCerts.Acme.Server.Tests.Composition;

/// <summary>
/// An edit of the settings file that fails validation keeps the previous values in force (ADR
/// 0059): nothing throws, the ACME Server goes on serving as before the edit, and the rejection is
/// in the audit trail and the readiness report until a reload of that section passes.
/// </summary>
public sealed class ConfigurationReloadTests
{
    private const string OfferSetting = "Acme:Validation:OfferedChallengeTypes";

    private const string OfferFailure =
        "Acme:Validation:OfferedChallengeTypes: 'htp-01' is not a challenge type this ACME Server implements; "
        + "it implements dns-01, dns-persist-01, http-01, tls-alpn-01.";

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer"))
            .WithList(OfferSetting, "dns-01");

    [Fact]
    public async Task A_value_that_fails_validation_keeps_the_previous_values_in_force_and_throws_nothing()
    {
        // Before this, the options monitor rebuilt its object inside the reload and threw: the
        // reload itself, and then every request reading the section, until the file was fixed.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        OfferedChallengeTypes offered = harness.Services.GetRequiredService<OfferedChallengeTypes>();
        Assert.False(offered.Offers("http-01"));

        harness.ReloadList(OfferSetting, "dns-01", "htp-01");

        Assert.True(offered.Offers("dns-01"));
        Assert.False(offered.Offers("http-01"));
        AcmeResponse registered = await client.RegisterAsync(TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Created, registered.StatusCode);
    }

    [Fact]
    public async Task A_rate_limit_that_fails_validation_leaves_registration_working()
    {
        // A permit limit of zero would have thrown in the limiter's constructor on the next
        // request; the previous limit stays in force instead.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        harness.ReloadConfiguration("Acme:RateLimiting:NewAccount:PermitLimit", "0");

        AcmeResponse registered = await client.RegisterAsync(TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Created, registered.StatusCode);
        AuditEvent rejected = harness.AuditSink.One(AuditEvents.ConfigurationReloadRejected);
        Assert.Equal("Acme:RateLimiting", rejected.Field(AuditFieldNames.Section));
        Assert.Equal("Acme:RateLimiting:NewAccount:PermitLimit must be at least 1.", rejected.Field(AuditFieldNames.Failures));
    }

    [Fact]
    public async Task A_value_that_cannot_be_parsed_is_a_rejection_like_one_that_fails_validation()
    {
        // The binder throws on "soon" before any validator runs; that used to escape the gate on
        // the file watcher's thread, unreported, while the administrator believed the edit applied.
        const string setting = "Acme:RateLimiting:NewAccount:PermitLimit";
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        harness.ReloadConfiguration(setting, "soon");

        AcmeResponse registered = await client.RegisterAsync(TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Created, registered.StatusCode);
        AuditEvent rejected = harness.AuditSink.One(AuditEvents.ConfigurationReloadRejected);
        Assert.Equal("Acme:RateLimiting", rejected.Field(AuditFieldNames.Section));
        Assert.Contains(setting, rejected.Field(AuditFieldNames.Failures));
        AcmeResponse degraded = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);
        Assert.Contains(""""configuration":{"status":"degraded","rejected":[{"section":"Acme:RateLimiting","""", degraded.Body);

        harness.ReloadConfiguration(setting, "5");
        AcmeResponse healthy = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Contains(""""configuration":{"status":"healthy"}"""", healthy.Body);
    }

    [Fact]
    public void The_revocation_switch_is_read_through_the_reload_gate()
    {
        // A section with no rule of its own is still guarded: a switch the binder cannot read is
        // rejected and the previous position stays in force, and a readable one applies.
        const string setting = "Acme:Revocation:Enabled";
        using AcmeServerHarness harness = Harness().WithSetting(setting, "false");
        using HttpClient client = harness.CreateClient();
        IOptionsMonitor<RevocationOptions> revocation = harness.Services.GetRequiredService<IOptionsMonitor<RevocationOptions>>();

        harness.ReloadConfiguration(setting, "perhaps");

        Assert.False(revocation.CurrentValue.Enabled);
        AuditEvent rejected = harness.AuditSink.One(AuditEvents.ConfigurationReloadRejected);
        Assert.Equal("Acme:Revocation", rejected.Field(AuditFieldNames.Section));
        Assert.Contains(setting, rejected.Field(AuditFieldNames.Failures));

        harness.ReloadConfiguration(setting, "true");

        Assert.True(revocation.CurrentValue.Enabled);
    }

    [Fact]
    public void The_issuance_switch_is_read_through_the_reload_gate()
    {
        const string setting = "Acme:Issuance:RecordClientInRequest";
        using AcmeServerHarness harness = Harness().WithSetting(setting, "false");
        using HttpClient client = harness.CreateClient();
        IOptionsMonitor<IssuanceOptions> issuance = harness.Services.GetRequiredService<IOptionsMonitor<IssuanceOptions>>();

        harness.ReloadConfiguration(setting, "perhaps");

        Assert.False(issuance.CurrentValue.RecordClientInRequest);
        AuditEvent rejected = harness.AuditSink.One(AuditEvents.ConfigurationReloadRejected);
        Assert.Equal("Acme:Issuance", rejected.Field(AuditFieldNames.Section));
        Assert.Contains(setting, rejected.Field(AuditFieldNames.Failures));

        harness.ReloadConfiguration(setting, "true");

        Assert.True(issuance.CurrentValue.RecordClientInRequest);
    }

    [Fact]
    public void A_rejected_reload_is_an_Audit_Event_naming_the_section_and_the_failures_and_no_record_of_a_change()
    {
        // 4002 lists only changes that took effect; 4003 says the section is not in force.
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();

        harness.ReloadList(OfferSetting, "dns-01", "htp-01");

        Assert.Empty(harness.AuditSink.Of(AuditEvents.ConfigurationReloaded));
        AuditEvent rejected = harness.AuditSink.One(AuditEvents.ConfigurationReloadRejected);
        Assert.Equal("configuration-reload", rejected.Field(AuditFieldNames.CorrelationId));
        Assert.Equal("Rejected", rejected.Field(AuditFieldNames.Outcome));
        Assert.Equal("Acme:Validation", rejected.Field(AuditFieldNames.Section));
        Assert.Equal(OfferFailure, rejected.Field(AuditFieldNames.Failures));
    }

    [Fact]
    public void The_correction_of_a_rejected_section_is_recorded_against_the_values_in_force()
    {
        // Not against the rejected value, which never took effect.
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();

        harness.ReloadList(OfferSetting, "dns-01", "htp-01");
        harness.ReloadList(OfferSetting, "dns-01", "http-01");

        AuditEvent reloaded = harness.AuditSink.One(AuditEvents.ConfigurationReloaded);
        Assert.Equal("Acme:Validation:OfferedChallengeTypes: 'dns-01' -> 'dns-01,http-01'", reloaded.Field(AuditFieldNames.Changes));
    }

    [Fact]
    public void Reverting_a_rejected_section_to_the_values_in_force_records_no_change()
    {
        // Nothing in force changed, so there is nothing to record, although the file did change.
        const string setting = "Acme:Revocation:Enabled";
        using AcmeServerHarness harness = Harness().WithSetting(setting, "false");
        using HttpClient client = harness.CreateClient();

        harness.ReloadConfiguration(setting, "perhaps");
        harness.ReloadConfiguration(setting, "false");

        Assert.Empty(harness.AuditSink.Of(AuditEvents.ConfigurationReloaded));
        Assert.Single(harness.AuditSink.Of(AuditEvents.ConfigurationReloadRejected));
    }

    [Fact]
    public void A_reload_that_changes_an_accepted_section_and_a_rejected_one_records_the_accepted_change_only()
    {
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();
        IConfigurationRoot configuration = harness.Services.GetRequiredService<IConfiguration>() as IConfigurationRoot ?? throw new InvalidOperationException("The configuration is not reloadable.");
        MemoryConfigurationProvider memory = configuration.Providers.OfType<MemoryConfigurationProvider>().Last();

        memory.Set($"{OfferSetting}:1", "htp-01");
        memory.Set("Acme:Health:AuditChannelMinimumRetention", "1.00:00:00");
        configuration.Reload();

        AuditEvent reloaded = harness.AuditSink.One(AuditEvents.ConfigurationReloaded);
        Assert.Equal("Acme:Health:AuditChannelMinimumRetention: '7.00:00:00' -> '1.00:00:00'", reloaded.Field(AuditFieldNames.Changes));
        Assert.Equal("Acme:Validation", harness.AuditSink.One(AuditEvents.ConfigurationReloadRejected).Field(AuditFieldNames.Section));
    }

    [Fact]
    public void A_section_that_stays_rejected_is_left_out_of_the_record_of_a_later_reload_of_another()
    {
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();

        harness.ReloadList(OfferSetting, "dns-01", "htp-01");
        harness.ReloadConfiguration("Acme:Health:AuditChannelMinimumRetention", "1.00:00:00");

        AuditEvent reloaded = harness.AuditSink.One(AuditEvents.ConfigurationReloaded);
        Assert.Equal("Acme:Health:AuditChannelMinimumRetention: '7.00:00:00' -> '1.00:00:00'", reloaded.Field(AuditFieldNames.Changes));
    }

    [Fact]
    public void A_rejection_the_file_watcher_repeats_is_recorded_once()
    {
        // File watchers fire more than once for one save, as the reload event already allows for.
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();

        harness.ReloadList(OfferSetting, "dns-01", "htp-01");
        harness.ReloadList(OfferSetting, "dns-01", "htp-01");

        Assert.Single(harness.AuditSink.Of(AuditEvents.ConfigurationReloadRejected));
    }

    [Fact]
    public void A_rejection_with_a_different_reason_is_a_new_Audit_Event()
    {
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();

        harness.ReloadList(OfferSetting, "dns-01", "htp-01");
        harness.ReloadList(OfferSetting, "dns-01", "tls-alpn-02");

        IReadOnlyList<AuditEvent> rejected = harness.AuditSink.Of(AuditEvents.ConfigurationReloadRejected);
        Assert.Equal(2, rejected.Count);
        Assert.Contains("'tls-alpn-02'", rejected[1].Field(AuditFieldNames.Failures));
    }

    [Fact]
    public async Task A_rejected_section_is_reported_degraded_until_a_reload_of_it_passes()
    {
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();
        OfferedChallengeTypes offered = harness.Services.GetRequiredService<OfferedChallengeTypes>();

        harness.ReloadList(OfferSetting, "dns-01", "htp-01");
        AcmeResponse degraded = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, degraded.StatusCode);
        Assert.Contains("\"status\":\"degraded\"", degraded.Body);
        Assert.Contains(
            $$""""configuration":{"status":"degraded","rejected":[{"section":"Acme:Validation","rejectedAt":"2026-03-01T12:00:00Z","failures":["{{OfferFailure}}"]}],"detail":"The last edit of the settings file was rejected for the sections listed, and their previous values are in force. Correct the file; the next reload that passes clears this."}"""",
            degraded.Body);

        harness.ReloadList(OfferSetting, "dns-01", "http-01");
        AcmeResponse healthy = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Contains(""""configuration":{"status":"healthy"}"""", healthy.Body);
        Assert.True(offered.Offers("http-01"));
    }

    [Fact]
    public async Task A_rejected_section_leaves_a_change_to_another_section_applied()
    {
        // The judgement is per section: the Health thresholds take effect although the Validation
        // section stands rejected.
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();

        harness.ReloadList(OfferSetting, "dns-01", "htp-01");
        harness.ReloadConfiguration("Acme:Health:AuditChannelMinimumRetention", "1.00:00:00");
        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Contains("\"minimumRetentionSeconds\":86400", ready.Body);
        Assert.Contains(""""configuration":{"status":"degraded","rejected":[{"section":"Acme:Validation","""", ready.Body);
    }

    [Fact]
    public async Task A_setting_read_at_startup_is_not_rebuilt_on_a_reload_so_a_bad_edit_waits_for_the_next_recycle()
    {
        // The base URL is read once; a reload neither applies it nor throws, and the next start
        // refuses it. The readiness report has nothing to say, because no live section was judged.
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();

        harness.ReloadConfiguration("Acme:BaseUrl", "not a url");

        string directory = await client.GetStringAsync("/acme/directory", TestContext.Current.CancellationToken);
        Assert.Contains("https://acme.example.test/acme/new-nonce", directory);
        Assert.Empty(harness.AuditSink.Of(AuditEvents.ConfigurationReloadRejected));
        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);
        Assert.Contains(""""configuration":{"status":"healthy"}"""", ready.Body);
    }
}
