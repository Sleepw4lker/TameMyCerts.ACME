using System.Data.Common;
using System.Net;
using System.Security.Claims;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Ports;
using TameMyCerts.Acme.Domain.Tests.Fakes;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.Logging;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Server.Tests.Logging;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// Monitoring can tell whether the ACME Server is working before users notice that it is not,
/// without publishing the state of the PKI to anonymous callers: liveness says only that the
/// process is up, and everything an attacker would enjoy knowing — which Certification Authorities
/// are unreachable, how full the database is — is behind the readiness endpoint, which answers
/// callers on this host and callers from the address ranges the deployment permits, by the
/// address the connection comes from and nothing else.
/// </summary>
public sealed class HealthTests
{
    private const string LivenessUrl = AcmeTestClient.LivenessUrl;
    private const string ReadinessUrl = AcmeTestClient.ReadinessUrl;
    private const string CertificationAuthorityName = "CONTOSO-ISSUING-CA";

    /// <summary>A harness with one Published Template and a database limit small enough to read.</summary>
    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness()
            .WithCertificationAuthority(CertificationAuthorityName, new CertificateTemplateSpec("AcmeWebServer"))
            .WithSetting("Acme:Database:SizeLimitBytes", "1000");

    /// <summary>Measures the database and probes the Certification Authorities, as a deployment's cycle does.</summary>
    private static async Task MeasureAsync(AcmeServerHarness harness, long usedBytes, CancellationToken cancellationToken)
    {
        harness.DatabaseSize.UsedBytes = usedBytes;
        await harness.RunAllCyclesAsync(cancellationToken);
    }

    [Fact]
    public async Task Liveness_is_public_and_reports_only_that_the_process_is_up()
    {
        // Everything below is broken, and the answer is still that the process is running: a
        // liveness probe decides whether to restart the worker, and nothing here is healed by one.
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.ProbeFailure = new InvalidOperationException("The RPC server is unavailable.");
        harness.DatabaseSize.Failure = new InvalidOperationException("The database is unreachable.");
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        using AcmeTestClient client = new(harness);

        AcmeResponse live = await client.GetAsync(LivenessUrl, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, live.StatusCode);
        Assert.Equal("application/json", live.ContentType);
        Assert.Equal("""{"status":"up"}""", live.Body);
        Assert.DoesNotContain(CertificationAuthorityName, live.Body, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("database", live.Body, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Liveness_costs_the_database_nothing()
    {
        // A nonce is a database row. A monitor polling liveness every few seconds would otherwise
        // write one each time, and liveness would fail with the database — which is the readiness
        // endpoint's job to report, not this one's.
        DatabaseCommands commands = new();
        using AcmeServerHarness harness = Harness().WithDatabaseInterceptor(commands);
        using AcmeTestClient client = new(harness);

        commands.Count = 0;
        AcmeResponse live = await client.GetAsync(LivenessUrl, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, live.StatusCode);
        Assert.Null(live.ReplayNonce);
        Assert.Equal(0, commands.Count);
    }

    [Fact]
    public async Task No_health_answer_may_be_cached_so_that_a_monitor_never_reads_an_old_state()
    {
        using AcmeServerHarness harness = Harness();
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);
        using AcmeTestClient client = new(harness);

        AcmeResponse live = await client.GetAsync(LivenessUrl, TestContext.Current.CancellationToken);
        AcmeResponse refused = await client.GetAsync(ReadinessUrl, TestContext.Current.CancellationToken);
        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, live.StatusCode);
        Assert.Equal("no-store", live.Header("Cache-Control"));
        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Equal("no-store", refused.Header("Cache-Control"));
        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
        Assert.Equal("no-store", ready.Header("Cache-Control"));
    }

    [Fact]
    public async Task The_probe_runs_in_the_discovery_cycle_under_the_name_a_failure_of_it_is_reported_by()
    {
        using AcmeServerHarness harness = Harness();

        BackgroundCycleReport discovery = await harness.RunDiscoveryCycleAsync(TestContext.Current.CancellationToken);

        Assert.Contains(discovery.Outcomes, outcome => outcome.Name == "Certification Authority reachability" && outcome.Failure is null);
    }

    [Fact]
    public async Task A_Certification_Authority_unreachable_refusing_or_hiding_its_templates_is_a_Warning_at_every_round()
    {
        // These are conditions an administrator acts on (docs/operations/diagnostic-log.md), and
        // one that persists is what an administrator searches the log for, so every probe round
        // writes its line rather than only the first.
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-CA-A", new CertificateTemplateSpec("AcmeWebServer"))
            .WithCertificationAuthority("CONTOSO-CA-B", new CertificateTemplateSpec("AcmeWebServer"))
            .WithCertificationAuthority("CONTOSO-CA-C", new CertificateTemplateSpec("AcmeWebServer"));
        harness.CertificationAuthorityClient.ProbeFailures[AcmeServerHarness.ConfigurationStringOf("CONTOSO-CA-A")] =
            new InvalidOperationException("The RPC server is unavailable.");
        harness.CertificationAuthorityClient.ProbeFailures[AcmeServerHarness.ConfigurationStringOf("CONTOSO-CA-B")] =
            new Domain.Issuance.EnrollmentRefusedException("Access is denied.", unchecked((int)0x80070005), new InvalidOperationException());

        await harness.RunDiscoveryCycleAsync(TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromMinutes(1));
        await harness.RunDiscoveryCycleAsync(TestContext.Current.CancellationToken);

        string[] expected =
        [
            "Certification Authority CONTOSO-CA-A could not be reached.",
            "Certification Authority CONTOSO-CA-B answered the Connect-Only Probe and refused to let this ACME Server request certificates: Access is denied.",
            "Certification Authority CONTOSO-CA-C answered the Connect-Only Probe, but the Certificate Templates it has loaded could not be read:",
        ];

        foreach (string start in expected)
        {
            LogCaptureEntry[] lines = [.. harness.Log.Entries.Where(entry => entry.Message.StartsWith(start, StringComparison.Ordinal))];
            Assert.Equal(2, lines.Length);
            Assert.All(lines, line => Assert.Equal(Microsoft.Extensions.Logging.LogLevel.Warning, line.Level));
        }

        Assert.Contains("The RPC server is unavailable.", harness.Log.Entries.First(entry => entry.Message.StartsWith(expected[0], StringComparison.Ordinal)).Exception, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_readiness_report_is_refused_to_a_remote_caller()
    {
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.ProbeFailure = new InvalidOperationException("The RPC server is unavailable.");
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        using AcmeTestClient client = new(harness);

        AcmeResponse refused = await client.GetAsync(ReadinessUrl, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Equal("application/problem+json", refused.ContentType);
        Assert.Equal(
            """{"type":"https://docs.tamemycerts.com/acme-server/problems/readinessRestricted","detail":"The Readiness Report is served to callers on this host and to addresses in Acme:Health:PermittedReadinessCallers only.","status":403}""",
            refused.Body);
        Assert.DoesNotContain(CertificationAuthorityName, refused.Body, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task The_readiness_report_is_served_to_a_caller_on_this_host()
    {
        using AcmeServerHarness harness = Harness();
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
        Assert.Equal("application/json", ready.ContentType);
        Assert.Equal(
            """
            {"status":"healthy","checkedAt":"2026-03-01T12:00:00Z","database":{"status":"healthy","level":"normal","usedBytes":250,"limitBytes":1000,"percentage":25,"measuredAt":"2026-03-01T12:00:00Z"},"discovery":{"status":"healthy","lastRefreshedAt":"2026-03-01T12:00:00Z","ageSeconds":0,"certificationAuthorities":1,"publishedTemplates":1,"enrollmentIdentity":"CONTOSO\\ACME01$","enrollmentIdentitySid":"S-1-5-21-1000-2000-3000-1105","certificateTemplates":[{"certificationAuthority":"CONTOSO-ISSUING-CA","certificateTemplate":"AcmeWebServer","certificateTemplateOid":"1.3.6.1.4.1.311.21.8.1000.3356447620","servable":true,"templateRevision":100,"validityPeriodSeconds":31536000,"renewalPeriodSeconds":3628800}],"templateSelection":[{"extendedKeyUsages":[],"key":"ECDSA P-256","outcome":"selected","certificateTemplates":["AcmeWebServer"],"fallback":false},{"extendedKeyUsages":["1.3.6.1.5.5.7.3.1","1.3.6.1.5.5.7.3.2"],"key":"ECDSA P-256","outcome":"selected","certificateTemplates":["AcmeWebServer"],"fallback":true}]},"certificationAuthorities":[{"name":"CONTOSO-ISSUING-CA","status":"healthy","probedAt":"2026-03-01T12:00:00Z"}],"revocation":{"status":"healthy","enabled":true,"checkedAt":"2026-03-01T12:00:00Z"},"validation":{"status":"healthy","state":"running","measuredAt":"2026-03-01T12:00:00Z","thresholdSeconds":50,"overdueChallenges":0},"auditSink":{"status":"healthy","lastSucceededAt":"2026-03-01T12:00:00Z"},"diagnosticLog":{"status":"healthy","detail":"Nothing has been written through this sink yet."},"auditChannel":{"status":"healthy","minimumRetentionSeconds":604800,"usedBytes":0,"maximumBytes":268435456,"detail":"The channel holds no Audit Events yet."},"adminChannel":{"status":"healthy","failedWrites":0},"configuration":{"status":"healthy"},"backgroundWork":{"status":"healthy"}}
            """,
            ready.Body);
    }

    [Fact]
    public async Task A_Published_Template_that_is_not_Servable_is_listed_with_its_defect_and_the_remedy_a_client_would_be_given()
    {
        // A template that was never Servable has no Audit Event, since 4001 reports one that
        // stopped being so; this is the one place an administrator learns why it is not offered,
        // and it says so in the words a client naming it as a profile would read. It degrades
        // nothing: most templates a Certification Authority publishes were never meant for ACME.
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority(
                CertificationAuthorityName,
                new CertificateTemplateSpec("AcmeWebServer"),
                new CertificateTemplateSpec("User") { EnrollPermitted = false })
            .WithSetting("Acme:Database:SizeLimitBytes", "1000");
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
        Assert.Contains("\"status\":\"healthy\",\"checkedAt\"", ready.Body);
        Assert.Contains(
            """"publishedTemplates":1,"enrollmentIdentity":"CONTOSO\\ACME01$","enrollmentIdentitySid":"S-1-5-21-1000-2000-3000-1105","certificateTemplates":[{"certificationAuthority":"CONTOSO-ISSUING-CA","certificateTemplate":"AcmeWebServer","certificateTemplateOid":"1.3.6.1.4.1.311.21.8.1000.3356447620","servable":true,"templateRevision":100,"validityPeriodSeconds":31536000,"renewalPeriodSeconds":3628800},{"certificationAuthority":"CONTOSO-ISSUING-CA","certificateTemplate":"User","certificateTemplateOid":"1.3.6.1.4.1.311.21.8.1000.1573634610","servable":false,"defect":"EnrollPermissionMissing","detail":"This ACME Server does not hold the Enroll permission on Certificate Template 'User'. Grant Enroll on the template to the identity this ACME Server runs as.","templateRevision":100,"validityPeriodSeconds":31536000,"renewalPeriodSeconds":3628800}],"templateSelection":[{"extendedKeyUsages":[],"key":"ECDSA P-256","outcome":"selected","certificateTemplates":["AcmeWebServer"],"fallback":false},{"extendedKeyUsages":["1.3.6.1.5.5.7.3.1","1.3.6.1.5.5.7.3.2"],"key":"ECDSA P-256","outcome":"selected","certificateTemplates":["AcmeWebServer"],"fallback":true}]}"""",
            ready.Body);
    }

    [Fact]
    public async Task A_Published_Template_stating_a_key_algorithm_this_ACME_Server_does_not_match_is_listed_with_the_algorithm_it_states()
    {
        // An administrator trying the next algorithm, SLH-DSA or a composite once AD CS offers one,
        // sees what was read from the template, not only that it is not served.
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority(
                CertificationAuthorityName,
                new CertificateTemplateSpec("AcmeWebServer"),
                new CertificateTemplateSpec("User") { KeyAlgorithm = "SLH-DSA" })
            .WithSetting("Acme:Database:SizeLimitBytes", "1000");
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Contains(
            """"certificateTemplate":"User","certificateTemplateOid":"1.3.6.1.4.1.311.21.8.1000.1573634610","servable":false,"defect":"KeyAlgorithmUnsupported","detail":"Certificate Template 'User' states the key algorithm 'SLH-DSA', which no certificate signing request can carry or which this ACME Server does not match: only RSA, ECDSA P-256, P-384 and P-521, and ML-DSA are served. Choose one of those on the template's Cryptography tab.","""",
            ready.Body);
    }

    [Fact]
    public async Task Each_Published_Template_reports_its_Template_Revision_validity_period_and_Renewal_Period_whether_or_not_it_is_Servable()
    {
        // These are facts about the Certificate Template, useful to the administrator fixing one that
        // is not Servable as much as to one checking one that is. Whole seconds, like every other
        // duration in the report.
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority(
                CertificationAuthorityName,
                new CertificateTemplateSpec("AcmeWebServer"),
                new CertificateTemplateSpec("User")
                {
                    EnrollPermitted = false,
                    MajorRevision = 7,
                    ExpirationPeriod = TimeSpan.FromDays(730),
                    OverlapPeriod = TimeSpan.FromDays(14),
                })
            .WithSetting("Acme:Database:SizeLimitBytes", "1000");
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Contains(
            """"servable":true,"templateRevision":100,"validityPeriodSeconds":31536000,"renewalPeriodSeconds":3628800}"""",
            ready.Body);
        Assert.Contains(
            """"defect":"EnrollPermissionMissing","""",
            ready.Body);
        Assert.Contains(
            """"templateRevision":7,"validityPeriodSeconds":63072000,"renewalPeriodSeconds":1209600}"""",
            ready.Body);
    }

    [Fact]
    public async Task A_validity_period_the_directory_does_not_state_is_left_out_of_the_report()
    {
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority(
                CertificationAuthorityName,
                new CertificateTemplateSpec("AcmeWebServer") { ExpirationPeriod = null })
            .WithSetting("Acme:Database:SizeLimitBytes", "1000");
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Contains("""{"certificationAuthority":"CONTOSO-ISSUING-CA","certificateTemplate":"AcmeWebServer",""", ready.Body);
        Assert.DoesNotContain("validityPeriodSeconds", ready.Body, StringComparison.Ordinal);
        Assert.Contains(""""servable":true,"templateRevision":100,"renewalPeriodSeconds":3628800}"""", ready.Body);
    }

    [Fact]
    public async Task A_Renewal_Period_the_directory_does_not_state_is_left_out_but_a_genuine_zero_is_reported()
    {
        // The Renewal Window treats both as zero; the report does not, because an administrator
        // reading "0" would take it for a decision and not for a value that could not be read.
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority(
                CertificationAuthorityName,
                new CertificateTemplateSpec("AcmeWebServer") { OverlapPeriod = null },
                new CertificateTemplateSpec("Zeroed") { OverlapPeriod = TimeSpan.Zero })
            .WithSetting("Acme:Database:SizeLimitBytes", "1000");
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Contains(""""servable":true,"templateRevision":100,"validityPeriodSeconds":31536000},"""", ready.Body);
        Assert.Contains(""""servable":true,"templateRevision":100,"validityPeriodSeconds":31536000,"renewalPeriodSeconds":0}"""", ready.Body);
    }

    [Fact]
    public async Task A_Certification_Authority_in_maintenance_mode_stops_every_template_it_publishes_and_stays_reachable()
    {
        // Removing Request Certificates from Authenticated Users is how an AD CS administrator takes
        // a CA out of service; the CA writes it to its directory object and the ACME Server reads it
        // there (ADR 0061). The CA is still up, so its own entry says so; each of its Published
        // Templates names the CA's permission as what stops it, before anything about the template.
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority(
                CertificationAuthorityName,
                new CertificateTemplateSpec("AcmeWebServer"),
                new CertificateTemplateSpec("User") { EnrollPermitted = false })
            .WithCertificationAuthority("CONTOSO-LAB-CA", new CertificateTemplateSpec("AcmeWebServer"))
            .WithSetting("Acme:Database:SizeLimitBytes", "1000");
        harness.ActiveDirectory.SetEnrollPermitted(CertificationAuthorityName, permitted: false);
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
        Assert.Contains("\"publishedTemplates\":1,", ready.Body);
        Assert.Contains(
            """{"certificationAuthority":"CONTOSO-ISSUING-CA","certificateTemplate":"AcmeWebServer","certificateTemplateOid":"1.3.6.1.4.1.311.21.8.1000.3356447620","servable":false,"defect":"CertificationAuthorityEnrollPermissionMissing","detail":"Certificate Template 'AcmeWebServer' is published on a Certification Authority that does not let this ACME Server request certificates: the Enroll permission (Request Certificates) on the Certification Authority itself is not granted to the identity this ACME Server runs as. Authenticated Users hold it by default, and a Certification Authority in maintenance mode has had it removed. Grant it on the Certification Authority's Security tab; if the console already shows it granted, the copy of the permissions in the directory, which the Certification Authority writes when they change, is stale.","templateRevision":100,"validityPeriodSeconds":31536000,"renewalPeriodSeconds":3628800}""",
            ready.Body);
        Assert.Contains(
            """{"certificationAuthority":"CONTOSO-ISSUING-CA","certificateTemplate":"User","certificateTemplateOid":"1.3.6.1.4.1.311.21.8.1000.1573634610","servable":false,"defect":"CertificationAuthorityEnrollPermissionMissing",""",
            ready.Body);
        Assert.Contains("""{"certificationAuthority":"CONTOSO-LAB-CA","certificateTemplate":"AcmeWebServer","certificateTemplateOid":"1.3.6.1.4.1.311.21.8.1000.3356447620","servable":true,"templateRevision":100,"validityPeriodSeconds":31536000,"renewalPeriodSeconds":3628800}""", ready.Body);
        Assert.Contains("""{"name":"CONTOSO-ISSUING-CA","status":"healthy","probedAt":"2026-03-01T12:00:00Z"}""", ready.Body);
    }

    [Fact]
    public async Task When_the_directory_cannot_say_who_the_Enrollment_Identity_is_the_report_names_none_and_the_process_token_stands_in()
    {
        // The Diagnostic Log carries the reason; the report shows the absence, which is what a
        // reader of a template's EnrollPermissionMissing should check first on an Application
        // Pool Identity deployment, since the process token does not carry the machine account.
        using AcmeServerHarness harness = Harness();
        harness.ActiveDirectory.EnrollmentIdentityUnresolved = "The server does not support the Who am I operation.";
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
        Assert.DoesNotContain("enrollmentIdentity", ready.Body, StringComparison.Ordinal);
        Assert.Contains(
            """"publishedTemplates":1,"certificateTemplates":[{"certificationAuthority":"CONTOSO-ISSUING-CA","certificateTemplate":"AcmeWebServer","certificateTemplateOid":"1.3.6.1.4.1.311.21.8.1000.3356447620","servable":true,"templateRevision":100,"validityPeriodSeconds":31536000,"renewalPeriodSeconds":3628800}],"templateSelection":[{"extendedKeyUsages":[],"key":"ECDSA P-256","outcome":"selected","certificateTemplates":["AcmeWebServer"],"fallback":false},{"extendedKeyUsages":["1.3.6.1.5.5.7.3.1","1.3.6.1.5.5.7.3.2"],"key":"ECDSA P-256","outcome":"selected","certificateTemplates":["AcmeWebServer"],"fallback":true}]}"""",
            ready.Body);
    }

    [Theory]
    [InlineData("192.0.2.0/24, 2001:db8::/32", "192.0.2.17")]
    [InlineData("192.0.2.0/24, 2001:db8::/32", "2001:db8::5")]
    [InlineData("192.0.2.0/24", "::ffff:192.0.2.17")]
    public async Task The_readiness_report_is_served_to_a_caller_from_a_permitted_range(string ranges, string caller)
    {
        // A monitoring system that is not on this host, reaching it from where the deployment says
        // it calls from. The IPv4-mapped form is what IIS hands over on a dual-stack host.
        using AcmeServerHarness harness = Harness().WithList("Acme:Health:PermittedReadinessCallers", ranges.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
        harness.RemoteIpAddress = IPAddress.Parse(caller);
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);
        using AcmeTestClient client = new(harness);

        AcmeResponse ready = await client.GetAsync(ReadinessUrl, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
        Assert.Contains("\"status\":\"healthy\"", ready.Body);
    }

    [Theory]
    [InlineData("192.0.2.77", "192.0.2.77")]
    [InlineData("::ffff:192.0.2.77", "192.0.2.77")]
    [InlineData("fe80::abcd%6", "fe80::abcd%9")]
    [InlineData("fe80::abcd", "fe80::abcd%6")]
    [InlineData("2001:db8::77", "2001:db8::77")]
    public async Task The_readiness_report_is_served_to_a_caller_from_an_address_of_this_host(string caller, string own)
    {
        // A monitoring agent on the node reaches the site by its host name, which resolves to the
        // host's own interface address, link-local first; nothing is configured for it.
        using AcmeServerHarness harness = Harness();
        harness.HostAddresses.Addresses.Add(IPAddress.Parse(own));
        harness.RemoteIpAddress = IPAddress.Parse(caller);
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);
        using AcmeTestClient client = new(harness);

        AcmeResponse ready = await client.GetAsync(ReadinessUrl, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
    }

    [Fact]
    public async Task The_readiness_report_is_refused_to_the_neighbour_of_an_address_of_this_host()
    {
        using AcmeServerHarness harness = Harness();
        harness.HostAddresses.Addresses.Add(IPAddress.Parse("192.0.2.77"));
        harness.RemoteIpAddress = IPAddress.Parse("192.0.2.78");
        using AcmeTestClient client = new(harness);

        AcmeResponse refused = await client.GetAsync(ReadinessUrl, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
    }

    [Fact]
    public async Task A_caller_outside_every_permitted_range_is_refused()
    {
        using AcmeServerHarness harness = Harness().WithList("Acme:Health:PermittedReadinessCallers", "192.0.2.0/24");
        harness.RemoteIpAddress = IPAddress.Parse("198.51.100.17");
        using AcmeTestClient client = new(harness);

        AcmeResponse refused = await client.GetAsync(ReadinessUrl, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Contains("https://docs.tamemycerts.com/acme-server/problems/readinessRestricted", refused.Body);
    }

    [Fact]
    public async Task An_authenticated_caller_from_an_address_not_permitted_is_refused()
    {
        // Who the site authenticated the caller as grants nothing (ADR 0070): with Windows
        // Authentication on the path, that would be every principal in the domain.
        using AcmeServerHarness harness = Harness();
        harness.AuthenticatedCaller = new ClaimsPrincipal(new ClaimsIdentity("Negotiate"));
        using AcmeTestClient client = new(harness);

        AcmeResponse refused = await client.GetAsync(ReadinessUrl, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
    }

    [Theory]
    [InlineData("X-Forwarded-For", "192.0.2.17")]
    [InlineData("X-Forwarded-For", "127.0.0.1")]
    [InlineData("Forwarded", "for=192.0.2.17")]
    public async Task A_forwarding_header_naming_a_permitted_address_is_not_believed(string header, string value)
    {
        // The header says whatever its sender wrote; only the connection's own address is judged.
        using AcmeServerHarness harness = Harness().WithList("Acme:Health:PermittedReadinessCallers", "192.0.2.0/24");
        using HttpClient client = harness.CreateClient();
        using HttpRequestMessage request = new(HttpMethod.Get, ReadinessUrl);
        request.Headers.Add(header, value);

        using HttpResponseMessage refused = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
    }

    [Fact]
    public async Task A_permitted_range_added_by_a_reload_is_served_on_the_next_request()
    {
        using AcmeServerHarness harness = Harness();
        harness.RemoteIpAddress = IPAddress.Parse("192.0.2.17");
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);
        using AcmeTestClient client = new(harness);
        AcmeResponse refused = await client.GetAsync(ReadinessUrl, TestContext.Current.CancellationToken);

        harness.ReloadList("Acme:Health:PermittedReadinessCallers", "192.0.2.0/24");
        AcmeResponse ready = await client.GetAsync(ReadinessUrl, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
    }

    [Fact]
    public async Task A_reload_with_a_range_that_is_not_one_is_rejected_and_the_previous_ranges_stay_in_force()
    {
        using AcmeServerHarness harness = Harness().WithList("Acme:Health:PermittedReadinessCallers", "192.0.2.0/24");
        harness.RemoteIpAddress = IPAddress.Parse("192.0.2.17");
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);
        using AcmeTestClient client = new(harness);

        harness.ReloadList("Acme:Health:PermittedReadinessCallers", "192.0.2/24");
        AcmeResponse ready = await client.GetAsync(ReadinessUrl, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
        Assert.Contains(
            """"configuration":{"status":"degraded","rejected":[{"section":"Acme:Health","rejectedAt":"2026-03-01T12:00:00Z","failures":["Acme:Health:PermittedReadinessCallers: '192.0.2/24' is not a CIDR range; write the network address in full, as '192.0.2.0/24'."]}]"""",
            ready.Body);
    }

    [Fact]
    public async Task A_database_that_cannot_be_reached_is_unhealthy_and_says_so_in_the_status_code()
    {
        // The measurement is a real query against the database, so its failure is the reachability
        // answer: nothing else the ACME Server does works without it.
        using AcmeServerHarness harness = Harness();
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);
        harness.DatabaseSize.Failure = new InvalidOperationException("The database is unreachable.");
        harness.Clock.Advance(TimeSpan.FromSeconds(30));
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, ready.StatusCode);
        Assert.Contains("\"status\":\"unhealthy\"", ready.Body);
        Assert.Contains(
            """"database":{"status":"unhealthy","level":"normal","usedBytes":250,"limitBytes":1000,"percentage":25,"measuredAt":"2026-03-01T12:00:00Z","detail":"The last measurement failed at 2026-03-01T12:00:30Z: The database is unreachable."}"""",
            ready.Body);
    }

    [Fact]
    public async Task A_database_that_is_reached_again_is_healthy_and_no_longer_shows_the_failure()
    {
        // A report that kept quoting a failure after the database came back would send an
        // administrator after a problem that is gone.
        using AcmeServerHarness harness = Harness();
        harness.DatabaseSize.Failure = new InvalidOperationException("The database is unreachable.");
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);
        harness.DatabaseSize.Failure = null;
        harness.Clock.Advance(TimeSpan.FromSeconds(30));
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Contains(
            """"database":{"status":"healthy","level":"normal","usedBytes":250,"limitBytes":1000,"percentage":25,"measuredAt":"2026-03-01T12:00:30Z"}"""",
            ready.Body);
    }

    [Fact]
    public async Task The_database_is_measured_in_the_background_cycle_under_the_name_a_failure_of_it_is_reported_by()
    {
        using AcmeServerHarness harness = Harness();
        harness.DatabaseSize.Failure = new InvalidOperationException("The database is unreachable.");

        BackgroundCycleReport report = await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        Assert.Contains(report.Outcomes, outcome => outcome.Name == "Database capacity" && outcome.Failure is not null);
    }

    [Fact]
    public async Task A_database_nobody_has_measured_yet_is_degraded_rather_than_reported_as_empty()
    {
        using AcmeServerHarness harness = Harness();

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
        Assert.Contains("\"status\":\"degraded\"", ready.Body);
        Assert.Contains(
            """"database":{"status":"degraded","detail":"The database has not been measured yet; the first background cycle measures it."}"""",
            ready.Body);
    }

    [Fact]
    public async Task A_database_at_its_limit_is_degraded_but_still_ready_to_serve()
    {
        // At the limit the ACME Server refuses new Orders and keeps revocation working (ADR 0021).
        // Answering a monitor with 503 would take the node out of rotation and with it the
        // revocation an administrator needs most at that moment.
        using AcmeServerHarness harness = Harness();
        await MeasureAsync(harness, usedBytes: 1000, TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
        Assert.Contains("\"status\":\"degraded\"", ready.Body);
        Assert.Contains(
            """"database":{"status":"degraded","level":"full","usedBytes":1000,"limitBytes":1000,"percentage":100"""",
            ready.Body);
    }

    [Fact]
    public async Task Discovery_staleness_is_reported_as_an_age_so_a_masked_outage_is_visible()
    {
        // The last known good view keeps issuance working through a domain controller outage
        // (ADR 0055), which is exactly what makes the outage silent. The age is what shows it.
        using AcmeServerHarness harness = Harness();
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);
        harness.ActiveDirectory.Failure = new InvalidOperationException("The LDAP server is unavailable.");
        harness.Clock.Advance(TimeSpan.FromMinutes(20));
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
        Assert.Contains("\"status\":\"degraded\"", ready.Body);
        Assert.Contains(
            """"discovery":{"status":"degraded","lastRefreshedAt":"2026-03-01T12:00:00Z","ageSeconds":1200,"certificationAuthorities":1,"publishedTemplates":1,"enrollmentIdentity":"CONTOSO\\ACME01$","enrollmentIdentitySid":"S-1-5-21-1000-2000-3000-1105","detail":"Active Directory was last read 00:20:00 ago, longer than the configured 00:15:00. The last known good view is being served.","certificateTemplates":[{"certificationAuthority":"CONTOSO-ISSUING-CA","certificateTemplate":"AcmeWebServer","certificateTemplateOid":"1.3.6.1.4.1.311.21.8.1000.3356447620","servable":true,"templateRevision":100,"validityPeriodSeconds":31536000,"renewalPeriodSeconds":3628800}],"templateSelection":[{"extendedKeyUsages":[],"key":"ECDSA P-256","outcome":"selected","certificateTemplates":["AcmeWebServer"],"fallback":false},{"extendedKeyUsages":["1.3.6.1.5.5.7.3.1","1.3.6.1.5.5.7.3.2"],"key":"ECDSA P-256","outcome":"selected","certificateTemplates":["AcmeWebServer"],"fallback":true}]}"""",
            ready.Body);
    }

    [Fact]
    public async Task A_view_last_read_before_the_clock_was_set_back_is_stale_a_full_threshold_after_it_was_read_with_its_true_age()
    {
        // The age is measured on the monotonic clock: a clock set back a day neither hides the
        // outage for a day nor makes the age negative. The time of the read is shown as it was.
        SettableClock clock = new(new DateTimeOffset(2026, 3, 1, 12, 0, 0, TimeSpan.Zero));
        using AcmeServerHarness harness = Harness().WithClock(clock);
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);
        harness.ActiveDirectory.Failure = new InvalidOperationException("The LDAP server is unavailable.");
        clock.Now -= TimeSpan.FromDays(1);
        clock.Now += TimeSpan.FromMinutes(20);
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Contains(""""discovery":{"status":"degraded","lastRefreshedAt":"2026-03-01T12:00:00Z","ageSeconds":1200,"""", ready.Body);
        Assert.Contains("Active Directory was last read 00:20:00 ago, longer than the configured 00:15:00.", ready.Body);
    }

    [Fact]
    public async Task A_view_exactly_as_old_as_the_staleness_threshold_is_not_yet_stale()
    {
        // The detail says "longer than the configured" threshold, so a view of exactly that age
        // is not yet stale.
        using AcmeServerHarness harness = Harness();
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);
        harness.ActiveDirectory.Failure = new InvalidOperationException("The LDAP server is unavailable.");
        harness.Clock.Advance(TimeSpan.FromMinutes(15));
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Contains(""""discovery":{"status":"healthy","lastRefreshedAt":"2026-03-01T12:00:00Z","ageSeconds":900,"certificationAuthorities":1,"publishedTemplates":1,"enrollmentIdentity":"CONTOSO\\ACME01$","enrollmentIdentitySid":"S-1-5-21-1000-2000-3000-1105","certificateTemplates":"""", ready.Body);
        Assert.DoesNotContain("longer than the configured", ready.Body);
    }

    [Fact]
    public async Task A_view_a_fraction_of_a_second_past_the_staleness_threshold_is_stale_in_the_report_and_the_Admin_Event_alike()
    {
        // The report and the Admin Event judge the same view by the same rule, so the two never
        // disagree: not even for the second the reported age rounds down to the threshold.
        using AcmeServerHarness harness = Harness();
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);
        harness.ActiveDirectory.Failure = new InvalidOperationException("The LDAP server is unavailable.");
        harness.Clock.Advance(TimeSpan.FromMinutes(15) + TimeSpan.FromMilliseconds(500));
        await harness.RunDiscoveryCycleAsync(TestContext.Current.CancellationToken);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Single(harness.AdminEventSink.Of(AdminEvents.ActiveDirectoryUnreadableTooLong));
        Assert.Contains(""""discovery":{"status":"degraded","lastRefreshedAt":"2026-03-01T12:00:00Z","ageSeconds":900,"""", ready.Body);
        Assert.Contains("Active Directory was last read 00:15:00.5000000 ago, longer than the configured 00:15:00.", ready.Body);
    }

    [Fact]
    public async Task A_template_whose_Certification_Authority_both_refused_and_lacks_the_permission_in_the_directory_is_given_the_directory_remedy()
    {
        // The "although the copy of its permissions in the directory does" wording is for a
        // refusal the directory copy contradicts (ADR 0061). Where the directory copy denies the
        // permission too, it says nothing false and the ordinary remedy stands.
        using AcmeServerHarness harness = Harness();
        harness.ActiveDirectory.SetEnrollPermitted(CertificationAuthorityName, permitted: false);
        harness.CertificationAuthorityClient.ProbeFailure = new EnrollmentRefusedException("Access is denied.", unchecked((int)0x80070005), new InvalidOperationException());
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Contains("refuses to let this ACME Server request certificates", ready.Body);
        Assert.Contains(
            """"defect":"CertificationAuthorityEnrollPermissionMissing","detail":"Certificate Template 'AcmeWebServer' is published on a Certification Authority that does not let this ACME Server request certificates: the Enroll permission (Request Certificates) on the Certification Authority itself is not granted to the identity this ACME Server runs as. Authenticated Users hold it by default, and a Certification Authority in maintenance mode has had it removed. Grant it on the Certification Authority's Security tab; if the console already shows it granted, the copy of the permissions in the directory, which the Certification Authority writes when they change, is stale.","""",
            ready.Body);
    }

    [Fact]
    public async Task A_view_in_which_no_Certificate_Template_is_Servable_is_unhealthy_because_the_directory_is_refused()
    {
        // The same fact the directory is refused on (ADR 0055), so that a monitor and the clients
        // never disagree, and the report names each template's defect for the administrator who
        // comes looking.
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority(CertificationAuthorityName, new CertificateTemplateSpec("AcmeWebServer") { EnrollPermitted = false })
            .WithSetting("Acme:Database:SizeLimitBytes", "1000");
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, ready.StatusCode);
        Assert.Contains("\"status\":\"unhealthy\",\"checkedAt\"", ready.Body);
        Assert.Contains(
            """"discovery":{"status":"unhealthy","lastRefreshedAt":"2026-03-01T12:00:00Z","ageSeconds":0,"certificationAuthorities":1,"publishedTemplates":0,"enrollmentIdentity":"CONTOSO\\ACME01$","enrollmentIdentitySid":"S-1-5-21-1000-2000-3000-1105","detail":"No Certificate Template is Servable, so the directory offers no profile and is refused. certificateTemplates names each one's defect.","certificateTemplates":[{"certificationAuthority":"CONTOSO-ISSUING-CA","certificateTemplate":"AcmeWebServer","certificateTemplateOid":"1.3.6.1.4.1.311.21.8.1000.3356447620","servable":false,"defect":"EnrollPermissionMissing","detail":"This ACME Server does not hold the Enroll permission on Certificate Template 'AcmeWebServer'. Grant Enroll on the template to the identity this ACME Server runs as.","templateRevision":100,"validityPeriodSeconds":31536000,"renewalPeriodSeconds":3628800}]}"""",
            ready.Body);
    }

    [Fact]
    public async Task A_directory_that_has_never_been_read_is_unhealthy_because_nothing_can_be_served()
    {
        using AcmeServerHarness harness = Harness();
        harness.ActiveDirectory.Failure = new InvalidOperationException("The LDAP server is unavailable.");
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, ready.StatusCode);
        Assert.Contains(
            """"discovery":{"status":"unhealthy","certificationAuthorities":0,"publishedTemplates":0,"detail":"Active Directory has never been read successfully, so no Certificate Template can be served.","certificateTemplates":[]}"""",
            ready.Body);
    }

    [Fact]
    public async Task A_Certification_Authority_that_is_a_root_carries_a_warning_and_is_still_healthy_and_serving()
    {
        using AcmeServerHarness harness = Harness();
        harness.ActiveDirectory.SetCertificationAuthorityCertificates(CertificationAuthorityName, CertificationAuthorityCertificates.Root());
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
        Assert.StartsWith("""{"status":"healthy",""", ready.Body);
        Assert.Contains("\"publishedTemplates\":1,", ready.Body);
        Assert.Contains("\"servable\":true", ready.Body);
        Assert.Contains(
            """"certificationAuthorities":[{"name":"CONTOSO-ISSUING-CA","status":"healthy","probedAt":"2026-03-01T12:00:00Z","warnings":[{"warning":"IssuingCertificationAuthorityIsRoot","detail":"The Certification Authority's own certificate is self-signed: it is a root issuing certificates directly, a single-tier PKI, which is supported, but discouraged. It serves, and the chain it delivers is the certificate and the root. But the root's private key is online on the Certification Authority, and the Certification Authority cannot be revoked: if its key is compromised, every relying party has to replace the root it trusts. Issue from a subordinate Certification Authority under an offline root."}]}]"""",
            ready.Body);
    }

    [Fact]
    public async Task A_Certification_Authority_that_is_subordinate_carries_no_warning()
    {
        using AcmeServerHarness harness = Harness();
        harness.ActiveDirectory.SetCertificationAuthorityCertificates(CertificationAuthorityName, CertificationAuthorityCertificates.Subordinate());
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.DoesNotContain("warnings", ready.Body);
    }

    [Fact]
    public async Task A_Certification_Authority_whose_certificate_expires_within_a_template_s_validity_and_Renewal_Period_carries_a_warning_naming_both()
    {
        // The template issues for a year with a six-week Renewal Period, so from 2026-03-01 it
        // needs the CA's certificate to last until 2027-04-12. It ends on 2027-04-01: AD CS will
        // truncate certificates from this template, which is the cause an administrator has to
        // see, since the shortened certificates alone look like a client renewing too often.
        using AcmeServerHarness harness = Harness();
        harness.ActiveDirectory.SetCertificationAuthorityCertificates(
            CertificationAuthorityName,
            CertificationAuthorityCertificates.Subordinate(new DateTimeOffset(2027, 4, 1, 0, 0, 0, TimeSpan.Zero)));
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
        Assert.StartsWith("""{"status":"healthy",""", ready.Body);
        Assert.Contains("\"servable\":true", ready.Body);
        Assert.Contains(
            """"certificationAuthorities":[{"name":"CONTOSO-ISSUING-CA","status":"healthy","probedAt":"2026-03-01T12:00:00Z","warnings":[{"warning":"CertificationAuthorityCertificateExpiresWithinTemplateLifetime","detail":"The Certification Authority's own certificate expires at 2027-04-01T00:00:00Z, sooner than Certificate Template 'AcmeWebServer' issues for plus its renewal period. The Certification Authority issues no certificate past its own expiry, so certificates from this template come out shorter than the template says, and a certificate shortened to less than twice the renewal period is renewed halfway through its life instead. Renew the Certification Authority's certificate while its remaining lifetime is still longer than the template's validity period plus its renewal period."}]}]"""",
            ready.Body);
    }

    [Fact]
    public async Task A_Certification_Authority_whose_certificate_outlasts_a_template_s_validity_and_Renewal_Period_exactly_carries_no_warning()
    {
        // 2026-03-01T12:00:00Z plus 365 days plus 42 days: a certificate issued now ends exactly
        // when the CA's does, and its Renewal Period is whole.
        using AcmeServerHarness harness = Harness();
        harness.ActiveDirectory.SetCertificationAuthorityCertificates(
            CertificationAuthorityName,
            CertificationAuthorityCertificates.Subordinate(new DateTimeOffset(2027, 4, 12, 12, 0, 0, TimeSpan.Zero)));
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.DoesNotContain("warnings", ready.Body);
    }

    [Fact]
    public async Task A_template_that_is_not_Servable_or_states_no_validity_raises_no_expiry_warning()
    {
        // Nothing is issued from the first, so nothing is truncated; for the second there is
        // nothing to compare the CA's expiry with.
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority(
                CertificationAuthorityName,
                new CertificateTemplateSpec("AcmeWebServer") { ExpirationPeriod = null },
                new CertificateTemplateSpec("User") { EnrollPermitted = false })
            .WithSetting("Acme:Database:SizeLimitBytes", "1000");
        harness.ActiveDirectory.SetCertificationAuthorityCertificates(
            CertificationAuthorityName,
            CertificationAuthorityCertificates.Subordinate(new DateTimeOffset(2026, 4, 1, 0, 0, 0, TimeSpan.Zero)));
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Contains("\"certificateTemplate\":\"AcmeWebServer\",", ready.Body);
        Assert.DoesNotContain("warnings", ready.Body);
    }

    [Fact]
    public async Task A_Certification_Authority_that_cannot_be_reached_is_named_to_a_permitted_caller_and_to_nobody_else()
    {
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.ProbeFailure = new InvalidOperationException("The RPC server is unavailable.");
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);
        using AcmeTestClient anonymous = new(harness);
        AcmeResponse live = await anonymous.GetAsync(LivenessUrl, TestContext.Current.CancellationToken);
        AcmeResponse refused = await anonymous.GetAsync(ReadinessUrl, TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
        Assert.Contains("\"status\":\"degraded\"", ready.Body);
        Assert.Contains(
            """"certificationAuthorities":[{"name":"CONTOSO-ISSUING-CA","status":"degraded","probedAt":"2026-03-01T12:00:00Z","detail":"The Certification Authority could not be reached: The RPC server is unavailable."}]"""",
            ready.Body);
        Assert.DoesNotContain(CertificationAuthorityName, live.Body, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(CertificationAuthorityName, refused.Body, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Reachability_is_the_connect_only_probe_rather_than_a_request_the_Certification_Authority_records()
    {
        using AcmeServerHarness harness = Harness();

        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        Assert.Equal(
            AcmeServerHarness.ConfigurationStringOf(CertificationAuthorityName),
            Assert.Single(harness.CertificationAuthorityClient.Probes));
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
    }

    [Fact]
    public async Task A_probe_round_enumerates_the_configuration_strings_once_however_many_Certification_Authorities_it_probes()
    {
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-CA-A", new CertificateTemplateSpec("AcmeWebServer"))
            .WithCertificationAuthority("CONTOSO-CA-B", new CertificateTemplateSpec("AcmeWebServer"))
            .WithCertificationAuthority("CONTOSO-CA-C", new CertificateTemplateSpec("AcmeWebServer"));

        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        Assert.Equal(3, harness.CertificationAuthorityClient.Probes.Count);
        Assert.Equal(1, harness.CertificationAuthorityClient.Refreshes);
    }

    [Fact]
    public async Task A_refresh_that_fails_does_not_stop_the_probes_from_running()
    {
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.RefreshFailure = new InvalidOperationException("The directory is down.");

        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        Assert.Single(harness.CertificationAuthorityClient.Probes);
    }

    [Fact]
    public async Task A_Certification_Authority_is_probed_no_more_than_once_an_interval()
    {
        // The cycle runs every thirty seconds and a connect to every Certification Authority that
        // often is noise on the wire for an answer that does not change that fast.
        using AcmeServerHarness harness = Harness();

        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromSeconds(30));
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        int withinTheInterval = harness.CertificationAuthorityClient.Probes.Count;
        harness.Clock.Advance(TimeSpan.FromSeconds(31));
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        Assert.Equal(1, withinTheInterval);
        Assert.Equal(2, harness.CertificationAuthorityClient.Probes.Count);
    }

    [Fact]
    public async Task Both_logging_sinks_are_reported_from_their_last_real_write()
    {
        // A probe write would pollute the log it is checking, so what is reported is how the last
        // Audit Event the ACME Server actually had to write went.
        using AcmeServerHarness harness = Harness();
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);
        harness.AuditSink.ThrowOnWrite = new InvalidOperationException("The channel is not registered.");
        harness.Clock.Advance(TimeSpan.FromSeconds(30));
        harness.Services.GetRequiredService<IAuditSink>().Write(
            AuditEvents.ServiceStoppedEvent(AuditEnvelope.ForService("test")));
        int written = harness.AuditSink.Written.Count;

        // What Serilog reports when the file sink cannot write: the sink itself never throws, so
        // this is the only way the Diagnostic Log's own failure is heard of.
        harness.Services.GetRequiredService<DiagnosticLogHealthReporter>()
            .ReportSelfLog("Unable to write to file acme-1234.log: access is denied");

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
        Assert.Contains("\"status\":\"degraded\"", ready.Body);
        Assert.Contains(
            """"auditSink":{"status":"degraded","lastSucceededAt":"2026-03-01T12:00:00Z","lastFailedAt":"2026-03-01T12:00:30Z","detail":"Audit Event 5001 ServiceStopped: The channel is not registered."}"""",
            ready.Body);
        Assert.Contains(
            """"diagnosticLog":{"status":"degraded","lastFailedAt":"2026-03-01T12:00:30Z","detail":"Unable to write to file acme-1234.log: access is denied"}"""",
            ready.Body);
        Assert.Equal(written, harness.AuditSink.Written.Count);
    }

    [Fact]
    public async Task A_sink_whose_last_write_succeeded_after_a_failure_is_healthy_and_no_longer_shows_the_failure()
    {
        // The failure stays on record with its time, but a report that kept quoting it after the
        // sink recovered would send an administrator after a problem that is gone.
        using AcmeServerHarness harness = Harness();
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);
        IAuditSink sink = harness.Services.GetRequiredService<IAuditSink>();
        harness.AuditSink.ThrowOnWrite = new InvalidOperationException("The channel is not registered.");
        harness.Clock.Advance(TimeSpan.FromSeconds(30));
        sink.Write(AuditEvents.ServiceStoppedEvent(AuditEnvelope.ForService("test")));
        harness.AuditSink.ThrowOnWrite = null;
        harness.Clock.Advance(TimeSpan.FromSeconds(30));
        sink.Write(AuditEvents.ServiceStoppedEvent(AuditEnvelope.ForService("test")));

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Contains(
            """"auditSink":{"status":"healthy","lastSucceededAt":"2026-03-01T12:01:00Z","lastFailedAt":"2026-03-01T12:00:30Z"}"""",
            ready.Body);
    }

    [Fact]
    public async Task An_audit_channel_the_installer_never_registered_is_degraded_from_startup_and_stays_so()
    {
        // The startup verdict is held apart from the write outcomes: a sink that accepts writes
        // while the channel is misregistered must not clear it.
        using AcmeServerHarness harness = Harness();
        harness.AuditChannelRegistration.Status = new AuditChannelRegistrationStatus(
            ProviderRegistered: false,
            ChannelExists: false,
            ChannelEnabled: false);
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
        Assert.Contains(
            """"auditSink":{"status":"degraded","lastSucceededAt":"2026-03-01T12:00:00Z","lastFailedAt":"2026-03-01T12:00:00Z","detail":"The audit channel is not usable: the provider TameMyCerts-ACME is not registered; the channel TameMyCerts-ACME/Operational does not exist."}"""",
            ready.Body);
    }

    [Fact]
    public async Task A_Diagnostic_Log_directory_that_cannot_be_written_is_degraded_from_startup_without_refusing_to_start()
    {
        // A log that cannot be written is not worth refusing every client over, and it is exactly
        // what nothing else would report: the sink that cannot write also cannot say so.
        string blocked = Path.Combine(Path.GetTempPath(), "tamemycerts-acme-tests", "blocked-" + Guid.NewGuid().ToString("N"));
        await File.WriteAllTextAsync(blocked, "", TestContext.Current.CancellationToken);

        try
        {
            using AcmeServerHarness harness = Harness()
                .WithSetting("Acme:DiagnosticLog:Directory", Path.Combine(blocked, "logs"));
            await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);

            AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

            Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
            Assert.Contains("\"status\":\"degraded\"", ready.Body);
            Assert.Contains(""""diagnosticLog":{"status":"degraded","detail":"The Diagnostic Log's directory """", ready.Body);
            Assert.Contains(
                "Create it and grant the identity this ACME Server runs as write access, or point Acme:DiagnosticLog:Directory somewhere it has it.",
                ready.Body,
                StringComparison.Ordinal);

            // A condition an administrator acts on, at the shipped default level, for whichever
            // sink can still take it (docs/operations/diagnostic-log.md).
            LogCaptureEntry line = Assert.Single(
                harness.Log.Entries,
                entry => entry.Message.StartsWith("The Diagnostic Log's directory ", StringComparison.Ordinal));
            Assert.Equal(Microsoft.Extensions.Logging.LogLevel.Error, line.Level);
            Assert.EndsWith(" Nothing is being written to the Diagnostic Log.", line.Message, StringComparison.Ordinal);
        }
        finally
        {
            File.Delete(blocked);
        }
    }

    [Fact]
    public async Task A_Diagnostic_Log_directory_that_can_be_written_but_not_listed_is_degraded_from_startup_without_refusing_to_start()
    {
        // The startup sweep lists the directory before the Diagnostic Log exists; a listing that
        // was refused used to escape it and stop the start. Now the start goes ahead, and the
        // startup check says why old files will never be swept.
        string directory = Path.Combine(Path.GetTempPath(), "tamemycerts-acme-tests", "unlistable-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);

        try
        {
            using var denied = ListingDenied.On(directory);
            using AcmeServerHarness harness = Harness().WithSetting("Acme:DiagnosticLog:Directory", directory);
            await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);

            AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

            Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
            Assert.Contains(""""diagnosticLog":{"status":"degraded","detail":"The Diagnostic Log's directory """", ready.Body);
            Assert.Contains("' can be written to but not listed: ", ready.Body, StringComparison.Ordinal);
            Assert.Contains(
                "Old Diagnostic Log files cannot be swept, so the directory grows without bound. Grant the Enrollment Identity, "
                + "the identity this ACME Server runs as, the List folder contents permission on it.",
                ready.Body,
                StringComparison.Ordinal);
            LogCaptureEntry line = Assert.Single(
                harness.Log.Entries,
                entry => entry.Message.StartsWith("The Diagnostic Log's directory ", StringComparison.Ordinal));
            Assert.Equal(Microsoft.Extensions.Logging.LogLevel.Error, line.Level);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public void A_writable_Diagnostic_Log_directory_is_announced_at_Information()
    {
        string directory = Path.Combine(Path.GetTempPath(), "tamemycerts-acme-tests", "writable-" + Guid.NewGuid().ToString("N"));

        try
        {
            using AcmeServerHarness harness = Harness()
                .WithSetting("Acme:DiagnosticLog:Directory", directory)
                .WithSetting("Logging:LogLevel:" + typeof(DiagnosticLogStartupCheck).FullName, "Information");

            using HttpClient client = harness.CreateClient();

            LogCaptureEntry line = Assert.Single(
                harness.Log.Entries,
                entry => entry.Category == typeof(DiagnosticLogStartupCheck).FullName && entry.Level == Microsoft.Extensions.Logging.LogLevel.Information);
            Assert.Equal($"The Diagnostic Log is being written to {directory}.", line.Message);
        }
        finally
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
    }

    [Fact]
    public async Task Wrap_pressure_on_the_audit_channel_is_reported_because_nothing_else_warns_about_it()
    {
        // A channel that wraps discards its oldest Audit Events and tells no collector. A full
        // channel whose oldest event is younger than the retention an administrator asked for is
        // the only symptom there is.
        using AcmeServerHarness harness = Harness();
        harness.AuditChannelRegistration.OldestEvent = harness.Clock.GetUtcNow().AddHours(-6);
        harness.AuditChannelRegistration.UsedBytes = 260_000_000;
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
        Assert.Contains("\"status\":\"degraded\"", ready.Body);
        Assert.Contains(
            """"auditChannel":{"status":"degraded","oldestEventAt":"2026-03-01T06:00:00Z","retentionSeconds":21600,"minimumRetentionSeconds":604800,"usedBytes":260000000,"maximumBytes":268435456,"detail":"The channel is full at 260000000 of 268435456 bytes and reaches back only 06:00:00, less than the configured 7.00:00:00: it is too small for the rate Audit Events are being written at, and the oldest are being discarded unannounced. Enlarge it from an elevated prompt, to twice its size with wevtutil sl TameMyCerts-ACME/Operational /ms:536870912; the chapter The audit channel in the User Guide says how large it should be."}"""",
            ready.Body);
    }

    [Fact]
    public async Task A_channel_with_room_to_spare_is_not_wrapping_however_young_its_oldest_event_is()
    {
        // The day after the installer registers the channel its oldest event is minutes old and
        // nothing has been discarded. Reporting that as wrap pressure would leave every new
        // deployment degraded for a week.
        using AcmeServerHarness harness = Harness();
        harness.AuditChannelRegistration.OldestEvent = harness.Clock.GetUtcNow().AddMinutes(-5);
        harness.AuditChannelRegistration.UsedBytes = 1_048_576;
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
        Assert.Contains("\"status\":\"healthy\"", ready.Body);
        Assert.Contains(
            """"auditChannel":{"status":"healthy","oldestEventAt":"2026-03-01T11:55:00Z","retentionSeconds":300,"minimumRetentionSeconds":604800,"usedBytes":1048576,"maximumBytes":268435456}"""",
            ready.Body);
    }

    [Fact]
    public async Task A_channel_whose_maximum_could_not_be_read_is_not_taken_for_a_full_one()
    {
        using AcmeServerHarness harness = Harness();
        harness.AuditChannelRegistration.OldestEvent = harness.Clock.GetUtcNow().AddHours(-6);
        harness.AuditChannelRegistration.UsedBytes = 260_000_000;
        harness.AuditChannelRegistration.MaximumBytes = 0;
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
        Assert.Contains("\"status\":\"healthy\"", ready.Body);
        Assert.Contains(
            """"auditChannel":{"status":"healthy","oldestEventAt":"2026-03-01T06:00:00Z","retentionSeconds":21600,"minimumRetentionSeconds":604800,"usedBytes":260000000,"maximumBytes":0}"""",
            ready.Body);
    }

    [Fact]
    public async Task A_full_channel_still_holding_events_older_than_the_threshold_is_healthy()
    {
        // The steady state of a channel sized correctly: it has been overwriting for months and
        // still reaches back further than anybody asked it to.
        using AcmeServerHarness harness = Harness();
        harness.AuditChannelRegistration.OldestEvent = harness.Clock.GetUtcNow().AddDays(-30);
        harness.AuditChannelRegistration.UsedBytes = 268_000_000;
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
        Assert.Contains("\"status\":\"healthy\"", ready.Body);
        Assert.Contains(
            """"auditChannel":{"status":"healthy","oldestEventAt":"2026-01-30T12:00:00Z","retentionSeconds":2592000,"minimumRetentionSeconds":604800,"usedBytes":268000000,"maximumBytes":268435456}"""",
            ready.Body);
    }

    [Fact]
    public async Task A_full_channel_reaching_back_exactly_the_minimum_retention_is_healthy()
    {
        // The detail says "less than the configured" retention, so exactly that much is enough.
        using AcmeServerHarness harness = Harness();
        harness.AuditChannelRegistration.OldestEvent = harness.Clock.GetUtcNow().AddDays(-7);
        harness.AuditChannelRegistration.UsedBytes = 268_000_000;
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Contains(
            """"auditChannel":{"status":"healthy","oldestEventAt":"2026-02-22T12:00:00Z","retentionSeconds":604800,"minimumRetentionSeconds":604800,"usedBytes":268000000,"maximumBytes":268435456}"""",
            ready.Body);
    }

    [Fact]
    public async Task A_channel_that_cannot_be_read_is_reported_rather_than_passed_over()
    {
        using AcmeServerHarness harness = Harness();
        harness.AuditChannelRegistration.ReadFailure = new InvalidOperationException("The Event Log service is not running.");
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
        Assert.Contains("\"status\":\"degraded\"", ready.Body);
        Assert.Contains(
            """"auditChannel":{"status":"degraded","minimumRetentionSeconds":604800,"detail":"The channel's occupancy could not be read: The Event Log service is not running."}"""",
            ready.Body);
    }

    [Fact]
    public async Task The_thresholds_are_configuration_rather_than_constants()
    {
        using AcmeServerHarness harness = Harness()
            .WithSetting("Acme:Health:DiscoveryStalenessThreshold", "00:01:00")
            .WithSetting("Acme:Health:AuditChannelMinimumRetention", "1.00:00:00");
        harness.AuditChannelRegistration.OldestEvent = harness.Clock.GetUtcNow().AddHours(-6);
        harness.AuditChannelRegistration.UsedBytes = 260_000_000;
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);
        harness.ActiveDirectory.Failure = new InvalidOperationException("The LDAP server is unavailable.");
        harness.Clock.Advance(TimeSpan.FromMinutes(2));
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Contains("\"ageSeconds\":120", ready.Body);
        Assert.Contains("longer than the configured 00:01:00", ready.Body);
        Assert.Contains("\"minimumRetentionSeconds\":86400", ready.Body);
        Assert.Contains("less than the configured 1.00:00:00", ready.Body);
    }

    [Fact]
    public async Task A_caller_on_this_host_reaching_a_dual_stack_site_is_still_on_this_host()
    {
        // IIS hands over the loopback address in its IPv4-mapped IPv6 form on a dual-stack host,
        // and that caller is as local as ::1 is.
        using AcmeServerHarness harness = Harness();
        harness.RemoteIpAddress = IPAddress.Parse("::ffff:127.0.0.1");
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);
        using AcmeTestClient client = new(harness);

        AcmeResponse ready = await client.GetAsync(ReadinessUrl, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
        Assert.Contains("\"status\":\"healthy\"", ready.Body);
    }

    [Fact]
    public async Task A_caller_on_this_host_over_IPv6_is_on_this_host()
    {
        using AcmeServerHarness harness = Harness();
        harness.RemoteIpAddress = IPAddress.IPv6Loopback;
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);
        using AcmeTestClient client = new(harness);

        AcmeResponse ready = await client.GetAsync(ReadinessUrl, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
    }

    [Fact]
    public async Task A_caller_with_no_address_at_all_is_not_taken_for_a_local_one()
    {
        using AcmeServerHarness harness = Harness();
        harness.RemoteIpAddress = null;
        using AcmeTestClient client = new(harness);

        AcmeResponse refused = await client.GetAsync(ReadinessUrl, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
    }

    [Fact]
    public async Task A_measurement_interrupted_at_shutdown_is_not_a_database_outage()
    {
        using AcmeServerHarness harness = Harness();
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);

        harness.DatabaseSize.Failure = new OperationCanceledException();
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
        Assert.Contains(""""database":{"status":"healthy","level":"normal","usedBytes":250"""", ready.Body);
    }

    [Fact]
    public async Task A_probe_interrupted_at_shutdown_is_not_a_Certification_Authority_being_down()
    {
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.ProbeFailure = new OperationCanceledException();

        BackgroundCycleReport report = await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.False(report.Succeeded);
        Assert.Contains(
            """"certificationAuthorities":[{"name":"CONTOSO-ISSUING-CA","status":"degraded","detail":"The Certification Authority has not been probed yet; the first background cycle probes it."}]"""",
            ready.Body);
    }

    /// <summary>Counts every command sent to the database: queries, scalars and writes alike.</summary>
    private sealed class DatabaseCommands : DbCommandInterceptor
    {
        public int Count { get; set; }

        public override InterceptionResult<DbDataReader> ReaderExecuting(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result)
        {
            Count++;

            return base.ReaderExecuting(command, eventData, result);
        }

        public override ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default)
        {
            Count++;

            return base.ReaderExecutingAsync(command, eventData, result, cancellationToken);
        }

        public override InterceptionResult<int> NonQueryExecuting(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result)
        {
            Count++;

            return base.NonQueryExecuting(command, eventData, result);
        }

        public override ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default)
        {
            Count++;

            return base.NonQueryExecutingAsync(command, eventData, result, cancellationToken);
        }

        public override InterceptionResult<object> ScalarExecuting(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<object> result)
        {
            Count++;

            return base.ScalarExecuting(command, eventData, result);
        }

        public override ValueTask<InterceptionResult<object>> ScalarExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<object> result,
            CancellationToken cancellationToken = default)
        {
            Count++;

            return base.ScalarExecutingAsync(command, eventData, result, cancellationToken);
        }
    }
}
