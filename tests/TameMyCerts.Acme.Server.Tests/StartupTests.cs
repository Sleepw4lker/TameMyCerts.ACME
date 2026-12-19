using System.Net;
using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests;

/// <summary>
/// A deployment that cannot work says so where an administrator is watching — at startup —
/// rather than at the first client request, and says what is wrong with it.
/// </summary>
public sealed class StartupTests
{
    private static string FailureFor(AcmeServerHarness harness)
    {
        OptionsValidationException failure = Assert.Throws<OptionsValidationException>(harness.CreateClient);

        return string.Join(" ", failure.Failures);
    }

    [Fact]
    public void Refuses_to_start_where_a_Validation_address_range_is_not_a_CIDR_range()
    {
        // ADR 0045: a boundary that cannot be read is worse than no boundary, and the shorthand
        // IPAddress.Parse would have accepted means a different set of hosts than it looks like.
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithList("Acme:Validation:PermittedQueryTargets", "10.1/16");

        Assert.Contains(
            "Acme:Validation:PermittedQueryTargets: '10.1/16' is not a CIDR range; write the network "
                + "address in full, as '10.1.0.0/16'.",
            FailureFor(harness));
    }

    [Fact]
    public void Refuses_to_start_where_an_offered_challenge_type_is_not_one_the_build_implements()
    {
        // ADR 0053: a typo that silently narrowed the offer to nothing would be worse than a
        // refusal to start, and the refusal names the types that can be offered.
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithList("Acme:Validation:OfferedChallengeTypes", "dns-01", "htp-01");

        Assert.Contains(
            "Acme:Validation:OfferedChallengeTypes: 'htp-01' is not a challenge type this ACME Server implements; "
                + "it implements dns-01, dns-persist-01, http-01, tls-alpn-01.",
            FailureFor(harness));
    }

    [Theory]
    [InlineData("https://bücher.example.test", "https://bücher.example.test/acme/account-hash/")]
    [InlineData("https://acme.example.test/a;b", "https://acme.example.test/a;b/acme/account-hash/")]
    public void Refuses_to_start_offering_dns_persist_01_where_the_base_URL_gives_a_hash_prefix_a_client_must_refuse(string baseUrl, string prefix)
    {
        // Draft-ietf-acme-dns-persist-03 section 4.1 item 3: a client finds dns-persist-01
        // "unavailable" when accountHashPrefix holds a character outside the URI and RFC 8659 value
        // sets. The URLs are built with a Unicode host kept as written, so it reaches the prefix.
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithSetting("Acme:BaseUrl", baseUrl)
            .WithList("Acme:Validation:DnsPersistIssuerDomainNames", "example.test")
            .WithList("Acme:Validation:OfferedChallengeTypes", "dns-01", "dns-persist-01");

        Assert.Contains(
            $"Acme:BaseUrl gives the dns-persist-01 account hash prefix '{prefix}', which a client must refuse",
            FailureFor(harness));
    }

    [Fact]
    public void Refuses_to_start_without_a_canonical_base_URL()
    {
        // Absolute URLs are handed to clients and stored, and forwarded headers are not trusted, so
        // there is nothing to fall back to.
        using AcmeServerHarness harness = new AcmeServerHarness().WithSetting("Acme:BaseUrl", "");

        Assert.Contains(
            "Acme:BaseUrl is required. Set it to the canonical absolute URL clients reach this ACME Server on, for "
                + "example 'https://acme.contoso.com/'.",
            FailureFor(harness));
    }

    [Theory]
    [InlineData("acme.contoso.com")]
    [InlineData("/acme")]
    [InlineData("ftp://acme.contoso.com")]
    [InlineData("http://acme.contoso.com")]
    public void Refuses_to_start_when_the_base_URL_is_not_an_absolute_https_URL(string baseUrl)
    {
        // ACME is served over HTTPS only (RFC 8555 section 6.1, ADR 0075): a plain http base URL
        // would hand clients addresses the ACME Server refuses.
        using AcmeServerHarness harness = new AcmeServerHarness().WithSetting("Acme:BaseUrl", baseUrl);

        Assert.Contains(
            $"Acme:BaseUrl ('{baseUrl}') is not an absolute https URL. ACME is served over HTTPS only.",
            FailureFor(harness));
    }

    [Theory]
    [InlineData("pki.example.test/terms.html")]
    [InlineData("data:text/plain,Do%20what%20thou%20wilt")]
    [InlineData("file://pki/terms.html")]
    public void Refuses_to_start_when_the_Terms_of_Service_URL_is_not_an_absolute_http_URL(string termsOfServiceUrl)
    {
        // The URL is shown to, or fetched by, a client's user; only http and https are something
        // they can follow. A data: URL is the one a developer would reach for by habit.
        using AcmeServerHarness harness = new AcmeServerHarness().WithSetting("Acme:TermsOfServiceUrl", termsOfServiceUrl);

        Assert.Contains(
            $"Acme:TermsOfServiceUrl ('{termsOfServiceUrl}') is not an absolute http or https URL. Leave it empty to offer no Terms of Service.",
            FailureFor(harness));
    }

    [Theory]
    [InlineData("pki.example.test/privacy.html")]
    [InlineData("data:text/plain,Nothing")]
    [InlineData("file://pki/privacy.html")]
    public void Refuses_to_start_when_the_privacy_policy_URL_is_not_an_absolute_http_URL(string privacyPolicyUrl)
    {
        using AcmeServerHarness harness = new AcmeServerHarness().WithSetting("Acme:PrivacyPolicyUrl", privacyPolicyUrl);

        Assert.Contains(
            $"Acme:PrivacyPolicyUrl ('{privacyPolicyUrl}') is not an absolute http or https URL. Leave it empty to link no privacy policy.",
            FailureFor(harness));
    }

    [Fact]
    public void Refuses_to_start_without_a_connection_string()
    {
        using AcmeServerHarness harness = new AcmeServerHarness().WithSetting("Acme:ConnectionString", "");

        Assert.Contains("Acme:ConnectionString is required", FailureFor(harness));
    }

    [Fact]
    public void Refuses_to_start_with_a_connection_string_that_carries_a_SQL_login()
    {
        // ADR 0035: the login would connect instead of the Enrollment Identity the installer granted
        // data access, and its password would sit in the settings file. A hand edit is caught here.
        using AcmeServerHarness harness = new AcmeServerHarness().WithSetting(
            "Acme:ConnectionString", "Server=(local);Database=TameMyCertsAcme;User ID=acme;Password=hunter2");

        string failure = FailureFor(harness);

        Assert.Contains("Acme:ConnectionString: The connection string carries a SQL Server login", failure);
        Assert.DoesNotContain("hunter2", failure);
    }

    [Fact]
    public void Refuses_to_start_with_a_refresh_interval_that_is_not_positive()
    {
        using AcmeServerHarness harness = new AcmeServerHarness().WithSetting("Acme:Discovery:RefreshInterval", "00:00:00");

        Assert.Contains("Acme:Discovery:RefreshInterval must be positive", FailureFor(harness));
    }

    [Theory]
    [InlineData("Acme:RateLimiting:NewAccount:PermitLimit", "0", "Acme:RateLimiting:NewAccount:PermitLimit must be at least 1")]
    [InlineData("Acme:RateLimiting:Nonce:PermitLimit", "-5", "Acme:RateLimiting:Nonce:PermitLimit must be at least 1")]
    [InlineData("Acme:RateLimiting:NewAccount:Window", "00:00:00", "Acme:RateLimiting:NewAccount:Window must be positive")]
    [InlineData("Acme:RateLimiting:Nonce:Window", "-00:01:00", "Acme:RateLimiting:Nonce:Window must be positive")]
    [InlineData("Acme:RateLimiting:CertificateRetrieval:PermitLimit", "0", "Acme:RateLimiting:CertificateRetrieval:PermitLimit must be at least 1")]
    [InlineData("Acme:RateLimiting:CertificateRetrieval:Window", "00:00:00", "Acme:RateLimiting:CertificateRetrieval:Window must be positive")]
    [InlineData("Acme:RateLimiting:FailedValidation:PermitLimit", "0", "Acme:RateLimiting:FailedValidation:PermitLimit must be at least 1")]
    [InlineData("Acme:RateLimiting:FailedValidation:Window", "00:00:00", "Acme:RateLimiting:FailedValidation:Window must be positive")]
    [InlineData("Acme:RateLimiting:DuplicateCertificate:Count", "-1", "Acme:RateLimiting:DuplicateCertificate:Count must be 0 (off) or more")]
    [InlineData("Acme:RateLimiting:DuplicateCertificate:Window", "00:00:00", "Acme:RateLimiting:DuplicateCertificate:Window must be positive")]
    public void Refuses_to_start_with_a_rate_limit_that_admits_nothing_or_never_resets(
        string key,
        string value,
        string failure)
    {
        using AcmeServerHarness harness = new AcmeServerHarness().WithSetting(key, value);

        Assert.Contains(failure, FailureFor(harness));
    }

    [Theory]
    [InlineData("Acme:Health:DiscoveryStalenessThreshold", "00:00:00", "Acme:Health:DiscoveryStalenessThreshold (00:00:00) must be positive")]
    [InlineData("Acme:Health:AuditChannelMinimumRetention", "-1.00:00:00", "Acme:Health:AuditChannelMinimumRetention (-1.00:00:00) must be positive")]
    [InlineData("Acme:Health:CertificationAuthorityProbeInterval", "00:00:00", "Acme:Health:CertificationAuthorityProbeInterval (00:00:00) must be positive")]
    [InlineData("Acme:AdminEvents:ClientFailuresInARow", "0", "Acme:AdminEvents:ClientFailuresInARow (0) must be between 1 and 10")]
    public void Refuses_to_start_with_a_health_or_Admin_channel_threshold_nothing_could_be_judged_against(
        string key,
        string value,
        string failure)
    {
        using AcmeServerHarness harness = new AcmeServerHarness().WithSetting(key, value);

        Assert.Contains(failure, FailureFor(harness));
    }

    [Fact]
    public void Refuses_to_start_with_a_permitted_readiness_caller_that_is_not_a_CIDR_range()
    {
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithList("Acme:Health:PermittedReadinessCallers", "192.0.2.0/24", "monitoring.contoso.com");

        Assert.Contains(
            "Acme:Health:PermittedReadinessCallers: 'monitoring.contoso.com' is not a CIDR range",
            FailureFor(harness));
    }

    [Theory]
    [InlineData("00:00:00")]
    [InlineData("-00:00:30")]
    [InlineData("00:00:00.0005")]
    [InlineData("49.17:02:47.295")]
    public void Refuses_to_start_with_a_background_cycle_interval_the_timer_cannot_run(string interval)
    {
        // The hosted service would otherwise fail on the timer's own argument exception, which
        // names no setting, and the cycle (Validation, retention, discovery refresh) would never run.
        using AcmeServerHarness harness = new AcmeServerHarness().WithSetting("Acme:BackgroundCycle:Interval", interval);

        string failure = FailureFor(harness);

        Assert.Contains("Acme:BackgroundCycle:Interval", failure);
        Assert.Contains("must be between 00:00:00.0010000 and 49.17:02:47.2940000", failure);
    }

    [Fact]
    public void Reports_every_configuration_problem_at_once()
    {
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithSetting("Acme:BaseUrl", "")
            .WithSetting("Acme:ConnectionString", "");

        string failures = FailureFor(harness);

        Assert.Contains("Acme:BaseUrl is required", failures);
        Assert.Contains("Acme:ConnectionString is required", failures);
    }

    [Fact]
    public void Refuses_to_start_against_a_database_with_no_schema()
    {
        // The installer never ran, or ran against a different server. ADR 0029: the ACME Server
        // does not create its own schema, because the identity it runs as holds data access only.
        using AcmeServerHarness harness = new AcmeServerHarness().WithSchemaRecordedAs();

        InvalidOperationException failure = Assert.Throws<InvalidOperationException>(harness.CreateClient);

        Assert.Contains("The database has no ACME Server schema", failure.Message);
        Assert.Contains("provision-database", failure.Message);
    }

    [Fact]
    public void Refuses_to_start_against_a_database_a_later_version_made()
    {
        // An upgrade that was rolled back by reinstalling the old build. The database is not
        // something this build can put right, and pretending otherwise would corrupt it.
        using AcmeServerHarness harness = new AcmeServerHarness().WithSchemaRecordedAs("29990101000000_FromTheFuture");

        InvalidOperationException failure = Assert.Throws<InvalidOperationException>(harness.CreateClient);

        Assert.Contains("newer than these binaries", failure.Message);
        Assert.Contains("A downgrade is not supported", failure.Message);
    }

    [Fact]
    public async Task Starts_and_answers_liveness_when_the_database_cannot_be_reached_at_all()
    {
        // An application pool that crash-loops through a database outage stays down after it, and
        // the Liveness Endpoint is what monitoring is watching meanwhile (ADR 0028). A schema that
        // cannot be read is not a schema that is wrong.
        using AcmeServerHarness harness = new AcmeServerHarness().WithUnreachableDatabase();

        using HttpClient client = harness.CreateClient();
        using HttpResponseMessage response = await client.GetAsync("/health/live", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("{\"status\":\"up\"}", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public void Starts_with_an_empty_directory()
    {
        // No Certification Authority is a deployment that is not finished, not a broken one.
        using AcmeServerHarness harness = new();

        using HttpClient client = harness.CreateClient();

        Assert.NotNull(client);
    }

    [Fact]
    public void Starts_when_the_directory_cannot_be_read()
    {
        // An application pool that crash-loops during a domain controller outage stays down after
        // it; one that starts empty heals on the next refresh.
        using AcmeServerHarness harness = new();
        harness.ActiveDirectory.Failure = new InvalidOperationException("The LDAP server is unavailable.");

        using HttpClient client = harness.CreateClient();

        Assert.NotNull(client);
    }
}
