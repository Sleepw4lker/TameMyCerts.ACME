using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Auditing;

/// <summary>
/// The ACME Server's own life in the audit trail: started, with what it is and serves — the
/// fastest answer to "it worked last week" — stopped, and the configuration reloaded with what
/// changed and never the value of a secret.
/// </summary>
public sealed class ServiceLifecycleTests
{
    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness()
            .WithCertificationAuthority(
                "CONTOSO-ISSUING-CA",
                new CertificateTemplateSpec("AcmeWebServer"),
                new CertificateTemplateSpec("AcmeCodeSigning"),
                new CertificateTemplateSpec("Blocked") { EnrollPermitted = false })
            .WithCertificationAuthority("FABRIKAM-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer"));

    [Fact]
    public void Start_records_version_platform_a_configuration_summary_and_how_many_Published_Templates_are_Servable()
    {
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();

        AuditEvent started = harness.AuditSink.One(AuditEvents.ServiceStarted);
        Assert.Equal("startup", started.Field(AuditFieldNames.CorrelationId));
        Assert.Equal("Started", started.Field(AuditFieldNames.Outcome));
        Assert.Equal(ServiceLifecycleAuditor.Version, started.Field(AuditFieldNames.Version));
        Assert.NotEmpty(started.Field(AuditFieldNames.Version)!);
        Assert.Contains(".NET", started.Field(AuditFieldNames.Platform));
        // The same template on two Certification Authorities is two Published Templates; the
        // one without Enroll is none.
        Assert.Equal("3", started.Field(AuditFieldNames.PublishedTemplateCount));
        string configuration = started.Field(AuditFieldNames.Configuration)!;
        Assert.Contains("BaseUrl=https://acme.example.test", configuration);
        Assert.Contains("ConnectionString=(set)", configuration);
        Assert.DoesNotContain("Allowlist", configuration);
        Assert.DoesNotContain("Integrated Security", configuration);
        Assert.DoesNotContain("TameMyCertsAcme", configuration);
    }

    [Fact]
    public void The_start_event_is_written_once_discovery_has_run_so_the_count_is_real()
    {
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();

        IReadOnlyList<AuditEvent> written = harness.AuditSink.Written;
        int firstServable = written.ToList().FindIndex(auditEvent => auditEvent.Id == AuditEvents.PublishedTemplateServable.Id);
        int started = written.ToList().FindIndex(auditEvent => auditEvent.Id == AuditEvents.ServiceStarted.Id);

        Assert.True(firstServable >= 0);
        Assert.True(started > firstServable);
    }

    [Fact]
    public void An_orderly_stop_is_recorded()
    {
        AcmeServerHarness harness = Harness();
        using (harness.CreateClient())
        {
            Assert.Empty(harness.AuditSink.Of(AuditEvents.ServiceStopped));
        }

        harness.Dispose();

        AuditEvent stopped = harness.AuditSink.One(AuditEvents.ServiceStopped);
        Assert.Equal("shutdown", stopped.Field(AuditFieldNames.CorrelationId));
        Assert.Equal("Stopped", stopped.Field(AuditFieldNames.Outcome));
    }

    [Fact]
    public void A_configuration_reload_is_recorded_with_what_changed_and_never_the_value_of_a_secret()
    {
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();

        harness.ReloadList("Acme:Validation:RetryDelays", "00:00:05", "00:00:15");
        // The whole value is redacted, not just a password in it: a server name says where the data is.
        harness.ReloadConfiguration(
            "Acme:ConnectionString", "Server=hunter2.contoso.com;Database=TameMyCertsAcme;Integrated Security=true");

        IReadOnlyList<AuditEvent> reloads = harness.AuditSink.Of(AuditEvents.ConfigurationReloaded);
        Assert.Equal(2, reloads.Count);
        Assert.Equal("configuration-reload", reloads[0].Field(AuditFieldNames.CorrelationId));
        Assert.Equal("Acme:Validation:RetryDelays: added '00:00:05,00:00:15'", reloads[0].Field(AuditFieldNames.Changes));
        Assert.Equal("Acme:ConnectionString: (redacted) -> (redacted)", reloads[1].Field(AuditFieldNames.Changes));
        Assert.DoesNotContain("hunter2", reloads[1].Field(AuditFieldNames.Changes));
    }

    [Fact]
    public void A_reload_that_changed_nothing_is_not_recorded_because_file_watchers_fire_more_than_once()
    {
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();

        harness.ReloadConfiguration("Acme:BaseUrl", AcmeServerHarness.BaseUrl);

        Assert.Empty(harness.AuditSink.Of(AuditEvents.ConfigurationReloaded));
    }

    [Fact]
    public void The_summary_names_what_is_not_set_without_quoting_anything_secret()
    {
        string summary = ServiceLifecycleAuditor.Summarize(new ConfigurationBuilder().Build());

        Assert.Equal(
            "BaseUrl=(default); ConnectionString=(not set); TermsOfServiceUrl=(none); Discovery:RefreshInterval=(default); " +
            "Database:SizeLimitBytes=(default); Validation:RetryDelays=(default); RateLimiting:Enabled=(default); " +
            "RateLimiting:NewAccount=(default)/(default); RateLimiting:Nonce=(default)/(default); " +
            "RateLimiting:CertificateRetrieval=(default)/(default); RateLimiting:NewOrder=(default)/(default); RateLimiting:NewOrderIdentifiers=(default)/(default); RateLimiting:ChallengeAttempt=(default)/(default); RateLimiting:FailedValidation=(default)/(default); RateLimiting:KeyChange=(default)/(default); " +
            "RateLimiting:VerificationFailure=(default)/(default); RateLimiting:RevocationRefusal=(default)/(default); " +
            "RateLimiting:DuplicateCertificate=(default)/(default); " +
            "Revocation:Enabled=(default); DiagnosticLog:Directory=(default)",
            summary);
    }

    [Fact]
    public void The_summary_reports_every_setting_from_its_own_key()
    {
        // Each value is different, so a setting read from the wrong key, or from none, shows.
        IConfiguration configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Acme:BaseUrl"] = "https://acme.contoso.com",
                ["Acme:ConnectionString"] = "Server=sql01;Database=TameMyCertsAcme;Integrated Security=true",
                ["Acme:Discovery:RefreshInterval"] = "00:10:00",
                ["Acme:Database:SizeLimitBytes"] = "2000000000",
                ["Acme:Validation:RetryDelays:0"] = "00:00:05",
                ["Acme:Validation:RetryDelays:1"] = "00:00:15",
                ["Acme:RateLimiting:Enabled"] = "false",
                ["Acme:RateLimiting:NewAccount:PermitLimit"] = "1",
                ["Acme:RateLimiting:NewAccount:Window"] = "00:01:01",
                ["Acme:RateLimiting:Nonce:PermitLimit"] = "2",
                ["Acme:RateLimiting:Nonce:Window"] = "00:01:02",
                ["Acme:RateLimiting:CertificateRetrieval:PermitLimit"] = "3",
                ["Acme:RateLimiting:CertificateRetrieval:Window"] = "00:01:03",
                ["Acme:RateLimiting:NewOrder:PermitLimit"] = "4",
                ["Acme:RateLimiting:NewOrder:Window"] = "00:01:04",
                ["Acme:RateLimiting:NewOrderIdentifiers:PermitLimit"] = "5",
                ["Acme:RateLimiting:NewOrderIdentifiers:Window"] = "00:01:05",
                ["Acme:RateLimiting:ChallengeAttempt:PermitLimit"] = "6",
                ["Acme:RateLimiting:ChallengeAttempt:Window"] = "00:01:06",
                ["Acme:RateLimiting:FailedValidation:PermitLimit"] = "11",
                ["Acme:RateLimiting:FailedValidation:Window"] = "00:01:11",
                ["Acme:RateLimiting:KeyChange:PermitLimit"] = "7",
                ["Acme:RateLimiting:KeyChange:Window"] = "00:01:07",
                ["Acme:RateLimiting:VerificationFailure:PermitLimit"] = "8",
                ["Acme:RateLimiting:VerificationFailure:Window"] = "00:01:08",
                ["Acme:RateLimiting:RevocationRefusal:PermitLimit"] = "9",
                ["Acme:RateLimiting:RevocationRefusal:Window"] = "00:01:09",
                ["Acme:RateLimiting:DuplicateCertificate:Count"] = "10",
                ["Acme:RateLimiting:DuplicateCertificate:Window"] = "7.00:00:00",
                ["Acme:Revocation:Enabled"] = "false",
            })
            .Build();

        string summary = ServiceLifecycleAuditor.Summarize(configuration);

        Assert.Equal(
            "BaseUrl=https://acme.contoso.com; ConnectionString=(set); TermsOfServiceUrl=(none); Discovery:RefreshInterval=00:10:00; " +
            "Database:SizeLimitBytes=2000000000; Validation:RetryDelays=00:00:05,00:00:15; RateLimiting:Enabled=false; " +
            "RateLimiting:NewAccount=1/00:01:01; RateLimiting:Nonce=2/00:01:02; " +
            "RateLimiting:CertificateRetrieval=3/00:01:03; RateLimiting:NewOrder=4/00:01:04; RateLimiting:NewOrderIdentifiers=5/00:01:05; RateLimiting:ChallengeAttempt=6/00:01:06; RateLimiting:FailedValidation=11/00:01:11; RateLimiting:KeyChange=7/00:01:07; " +
            "RateLimiting:VerificationFailure=8/00:01:08; RateLimiting:RevocationRefusal=9/00:01:09; " +
            "RateLimiting:DuplicateCertificate=10/7.00:00:00; " +
            "Revocation:Enabled=false; DiagnosticLog:Directory=(default)",
            summary);
    }

    [Fact]
    public void Start_states_the_Terms_of_Service_in_effect_in_the_Diagnostic_Log()
    {
        using AcmeServerHarness harness = Harness()
            .WithSetting("Acme:TermsOfServiceUrl", "https://pki.contoso.com/acme-terms")
            .WithSetting("Logging:LogLevel:" + typeof(ServiceLifecycleAuditor).FullName, "Information");
        using HttpClient client = harness.CreateClient();

        Assert.Contains(
            harness.Log.Entries,
            entry => entry.Category == typeof(ServiceLifecycleAuditor).FullName &&
                entry.Level == LogLevel.Information &&
                entry.Message == "Acme:TermsOfServiceUrl is in effect: https://pki.contoso.com/acme-terms.");
    }

    [Fact]
    public void The_summary_quotes_a_Terms_of_Service_URL_and_a_Diagnostic_Log_directory_that_are_set()
    {
        IConfiguration configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Acme:TermsOfServiceUrl"] = "https://pki.contoso.com/acme-terms",
                ["Acme:DiagnosticLog:Directory"] = @"D:\Logs\TameMyCerts ACME",
            })
            .Build();

        string summary = ServiceLifecycleAuditor.Summarize(configuration);

        Assert.Contains("; TermsOfServiceUrl=https://pki.contoso.com/acme-terms; ", summary, StringComparison.Ordinal);
        Assert.EndsWith(@"; DiagnosticLog:Directory=D:\Logs\TameMyCerts ACME", summary, StringComparison.Ordinal);
    }
}
