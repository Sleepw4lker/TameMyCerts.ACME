using System.Net;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Server.Composition;
using TameMyCerts.Acme.Server.Health;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// One reverse proxy in front, re-encrypting to the HTTPS binding: through a Trusted Proxy the
/// Client Address is the last hop of <c>X-Forwarded-For</c>, for rate limits, Audit Events, the
/// Diagnostic Log and <c>TmcAcmeClientIp</c>; from anyone else the header is ignored, nothing else
/// a proxy could send is read at all, and readiness is never served to a request carrying one.
/// </summary>
public sealed class TrustedProxyTests
{
    private const string TrustedProxies = "Acme:TrustedProxies";
    private const string Proxy = "192.0.2.5";
    private const string Client = "198.51.100.7";
    private const string DnsName = "www.example.test";

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer"))
            .WithSetting("Acme:RateLimiting:DuplicateCertificate:Count", "0");

    /// <summary>A harness whose requests come through the Trusted Proxy, carrying <paramref name="forwardedFor"/>.</summary>
    private static AcmeServerHarness ThroughProxy(params string[] forwardedFor)
    {
        AcmeServerHarness harness = Harness().WithList(TrustedProxies, Proxy, "2001:db8:5::/64");
        harness.RemoteIpAddress = IPAddress.Parse(Proxy);
        harness.ForwardedFor = forwardedFor;

        return harness;
    }

    private static async Task<AuditEvent> AccountCreatedAsync(AcmeServerHarness harness)
    {
        using AcmeTestClient client = new(harness);
        AcmeResponse created = await client.RegisterAsync(TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);

        return harness.AuditSink.One(AuditEvents.AccountCreated);
    }

    private static async Task<string> ConfigurationAsync(AcmeServerHarness harness)
    {
        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);
        int start = ready.Body.IndexOf("\"configuration\":", StringComparison.Ordinal);
        int end = ready.Body.IndexOf(",\"backgroundWork\":", start, StringComparison.Ordinal);

        return ready.Body[start..end];
    }

    private static async Task<HttpStatusCode> GetAsync(AcmeServerHarness harness, string url)
    {
        using HttpClient client = harness.CreateClient();
        using HttpResponseMessage response = await client.GetAsync(url, TestContext.Current.CancellationToken);

        return response.StatusCode;
    }

    // Who a request is attributed to.

    [Theory]
    [InlineData("")]
    [InlineData("192.0.2.0/24")]
    public async Task A_forwarding_header_from_an_address_that_is_not_a_Trusted_Proxy_is_ignored(string trustedProxies)
    {
        // The sender says whatever it likes, and is still counted and recorded as itself.
        using AcmeServerHarness harness = Harness().WithList(TrustedProxies, trustedProxies.Split(',', StringSplitOptions.RemoveEmptyEntries));
        harness.ForwardedFor = [Client];

        AuditEvent created = await AccountCreatedAsync(harness);

        Assert.Equal("203.0.113.10", created.Field(AuditFieldNames.SourceAddress));
        Assert.Equal(string.Empty, created.Field(AuditFieldNames.ProxyAddress));
    }

    [Fact]
    public async Task Without_a_forwarding_header_the_proxy_field_is_empty()
    {
        using AcmeServerHarness harness = Harness();

        AuditEvent created = await AccountCreatedAsync(harness);

        Assert.Equal("203.0.113.10", created.Field(AuditFieldNames.SourceAddress));
        Assert.Equal(string.Empty, created.Field(AuditFieldNames.ProxyAddress));
    }

    [Theory]
    [InlineData(Proxy, Client, Client)]
    [InlineData("::ffff:" + Proxy, "::ffff:" + Client, Client)]
    [InlineData("2001:db8:5::17", "2001:db8:77::1", "2001:db8:77::1")]
    public async Task Through_a_Trusted_Proxy_an_Audit_Event_records_the_Client_Address_and_the_proxy(string proxy, string forwardedFor, string recorded)
    {
        using AcmeServerHarness harness = ThroughProxy(forwardedFor);
        harness.RemoteIpAddress = IPAddress.Parse(proxy);

        AuditEvent created = await AccountCreatedAsync(harness);

        Assert.Equal(recorded, created.Field(AuditFieldNames.SourceAddress));
        Assert.Equal(proxy.Replace("::ffff:", string.Empty, StringComparison.Ordinal), created.Field(AuditFieldNames.ProxyAddress));
    }

    [Theory]
    [InlineData("203.0.113.99, " + Client)]
    [InlineData("203.0.113.99|" + Client)]
    [InlineData("203.0.113.99,198.51.100.7")]
    [InlineData(Client + ":51234")]
    [InlineData(" " + Client + " ")]
    public async Task Only_the_last_hop_counts_across_every_line_with_or_without_a_port(string lines)
    {
        // Every hop before the last is whatever the client sent; the last is the proxy's own. A
        // bar separates the header lines the request carries.
        using AcmeServerHarness harness = ThroughProxy(lines.Split('|'));

        AuditEvent created = await AccountCreatedAsync(harness);

        Assert.Equal(Client, created.Field(AuditFieldNames.SourceAddress));
    }

    [Fact]
    public async Task An_IPv6_last_hop_in_brackets_with_a_port_is_read()
    {
        using AcmeServerHarness harness = ThroughProxy("[2001:db8:77::1]:443");

        AuditEvent created = await AccountCreatedAsync(harness);

        Assert.Equal("2001:db8:77::1", created.Field(AuditFieldNames.SourceAddress));
    }

    [Theory]
    [InlineData(Client + ", unknown")]
    [InlineData("")]
    [InlineData(Client + ",")]
    [InlineData("proxy.contoso.com")]
    public async Task A_last_hop_that_is_not_an_address_leaves_the_connection_address_in_place(string forwardedFor)
    {
        using AcmeServerHarness harness = ThroughProxy(forwardedFor);

        AuditEvent created = await AccountCreatedAsync(harness);

        Assert.Equal(Proxy, created.Field(AuditFieldNames.SourceAddress));
        Assert.Equal(string.Empty, created.Field(AuditFieldNames.ProxyAddress));
    }

    [Fact]
    public async Task Issuance_records_the_Client_Address_and_the_proxy_and_TmcAcmeClientIp_carries_the_Client_Address()
    {
        using AcmeServerHarness harness = ThroughProxy(Client).WithSetting("Acme:Issuance:RecordClientInRequest", "true");
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();

        await client.ObtainCertificateAsync(harness, key, TestContext.Current.CancellationToken, DnsName);

        AuditEvent issued = harness.AuditSink.One(AuditEvents.CertificateIssued);
        Assert.Equal(Client, issued.Field(AuditFieldNames.SourceAddress));
        Assert.Equal(Proxy, issued.Field(AuditFieldNames.ProxyAddress));
        CertificateSubmission submission = harness.CertificationAuthorityClient.Submissions[^1];
        Assert.Equal(Client, Assert.Single(submission.Attributes!, attribute => attribute.Name == RequestAttributeNames.ClientIp).Value);
    }

    [Fact]
    public async Task A_duplicate_certificate_refusal_records_the_Client_Address_and_the_proxy()
    {
        using AcmeServerHarness harness = ThroughProxy(Client).WithSetting("Acme:RateLimiting:DuplicateCertificate:Count", "1");
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        await client.ObtainCertificateAsync(harness, key, TestContext.Current.CancellationToken, DnsName);

        AcmeResponse refused = await client.NewOrderAsync(
            AcmeTestClient.OrderPayload(null, null, [("dns", DnsName)]),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        AuditEvent duplicate = harness.AuditSink.One(AuditEvents.DuplicateCertificateRefused);
        Assert.Equal(Client, duplicate.Field(AuditFieldNames.SourceAddress));
        Assert.Equal(Proxy, duplicate.Field(AuditFieldNames.ProxyAddress));
    }

    [Fact]
    public async Task The_Diagnostic_Log_names_the_Client_Address_and_the_proxy()
    {
        using AcmeServerHarness harness = ThroughProxy(Client).WithSetting("Logging:LogLevel:Default", "Information");
        harness.RequestScheme = Uri.UriSchemeHttp;

        await GetAsync(harness, "/acme/directory");

        Assert.Single(
            harness.Log.Entries,
            entry => entry.Level == LogLevel.Information
                && entry.Message == $"A request from {Client} through Trusted Proxy {Proxy} did not arrive over HTTPS and is answered 403 httpsRequired.");
    }

    [Fact]
    public async Task Rate_limits_count_each_client_behind_the_proxy_on_its_own()
    {
        using AcmeServerHarness harness = ThroughProxy(Client).WithSetting("Acme:RateLimiting:NewAccount:PermitLimit", "1");
        using AcmeTestClient first = new(harness);
        using AcmeTestClient again = new(harness);
        using AcmeTestClient other = new(harness);

        AcmeResponse firstResponse = await first.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse againResponse = await again.RegisterAsync(TestContext.Current.CancellationToken);
        harness.ForwardedFor = ["198.51.100.8"];
        AcmeResponse otherResponse = await other.RegisterAsync(TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, firstResponse.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, againResponse.StatusCode);
        Assert.Equal(HttpStatusCode.Created, otherResponse.StatusCode);
    }

    [Fact]
    public async Task Rate_limits_ignore_a_header_from_an_address_that_is_not_a_Trusted_Proxy()
    {
        // Rotating spoofed values buys an attacker no fresh budget.
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:NewAccount:PermitLimit", "1");
        using AcmeTestClient first = new(harness);
        using AcmeTestClient second = new(harness);

        harness.ForwardedFor = ["198.51.100.1"];
        AcmeResponse firstResponse = await first.RegisterAsync(TestContext.Current.CancellationToken);
        harness.ForwardedFor = ["198.51.100.2"];
        AcmeResponse secondResponse = await second.RegisterAsync(TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, firstResponse.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, secondResponse.StatusCode);
    }

    [Fact]
    public async Task A_proxy_added_by_a_reload_is_trusted_on_the_next_request()
    {
        using AcmeServerHarness harness = Harness();
        harness.RemoteIpAddress = IPAddress.Parse(Proxy);
        harness.ForwardedFor = [Client];
        using HttpClient warmUp = harness.CreateClient();

        harness.ReloadList(TrustedProxies, Proxy);
        AuditEvent created = await AccountCreatedAsync(harness);

        Assert.Equal(Client, created.Field(AuditFieldNames.SourceAddress));
    }

    // What is never read.

    [Fact]
    public async Task X_Forwarded_Proto_from_a_Trusted_Proxy_does_not_make_a_request_in_clear_HTTPS()
    {
        using AcmeServerHarness harness = ThroughProxy(Client);
        harness.RequestScheme = Uri.UriSchemeHttp;
        using HttpClient client = harness.CreateClient();
        client.DefaultRequestHeaders.Add("X-Forwarded-Proto", "https");

        using HttpResponseMessage refused = await client.GetAsync("/acme/directory", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Contains("httpsRequired", await refused.Content.ReadAsStringAsync(TestContext.Current.CancellationToken), StringComparison.Ordinal);
    }

    [Fact]
    public async Task X_Forwarded_Host_from_a_Trusted_Proxy_does_not_change_a_URL()
    {
        using AcmeServerHarness harness = ThroughProxy(Client);
        using HttpClient client = harness.CreateClient();
        client.DefaultRequestHeaders.Add("X-Forwarded-Host", "evil.example");

        string directory = await client.GetStringAsync("/acme/directory", TestContext.Current.CancellationToken);

        Assert.DoesNotContain("evil.example", directory, StringComparison.Ordinal);
        Assert.Contains(AcmeServerHarness.BaseUrl + "/acme/new-nonce", directory, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Forwarded_from_a_Trusted_Proxy_is_not_read()
    {
        using AcmeServerHarness harness = ThroughProxy();
        harness.ForwardedFor = null;
        using AcmeTestClient client = new(harness);
        client.Http.DefaultRequestHeaders.Add("Forwarded", $"for={Client}");

        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AuditEvent created = harness.AuditSink.One(AuditEvents.AccountCreated);
        Assert.Equal(Proxy, created.Field(AuditFieldNames.SourceAddress));
        Assert.Equal(string.Empty, created.Field(AuditFieldNames.ProxyAddress));
    }

    // Readiness.

    [Theory]
    [InlineData("127.0.0.1", Client)]
    [InlineData("127.0.0.1", "127.0.0.1")]
    [InlineData("192.0.2.17", "")]
    [InlineData(Proxy, "192.0.2.17")]
    public async Task A_request_carrying_X_Forwarded_For_is_never_served_readiness(string caller, string forwardedFor)
    {
        // From this host, from a permitted range, and through a Trusted Proxy in a permitted range:
        // the header's presence is enough, whatever it says.
        using AcmeServerHarness harness = Harness()
            .WithList("Acme:Health:PermittedReadinessCallers", "192.0.2.0/24")
            .WithList(TrustedProxies, Proxy);
        harness.RemoteIpAddress = IPAddress.Parse(caller);
        harness.ForwardedFor = [forwardedFor];
        using HttpClient client = harness.CreateClient();

        using HttpResponseMessage refused = await client.GetAsync(AcmeTestClient.ReadinessUrl, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Equal(
            """{"type":"https://docs.tamemycerts.com/acme-server/problems/readinessRestricted","detail":"The Readiness Report is never served to a request carrying a forwarding header (X-Forwarded-For, Forwarded, X-Real-IP, X-Forwarded-Host, X-Forwarded-Proto or Via): read it from this host or from an address in Acme:Health:PermittedReadinessCallers, not through a proxy.","status":403}""",
            await refused.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_Trusted_Proxy_probing_readiness_without_the_header_is_judged_by_its_own_address()
    {
        using AcmeServerHarness harness = ThroughProxy().WithList("Acme:Health:PermittedReadinessCallers", "192.0.2.0/24");
        harness.ForwardedFor = null;
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, await GetAsync(harness, AcmeTestClient.ReadinessUrl));
    }

    // Misconfiguration, as readiness warnings.

    [Fact]
    public async Task No_warning_stands_while_proxy_and_list_agree()
    {
        using AcmeServerHarness harness = ThroughProxy(Client);
        await GetAsync(harness, "/acme/directory");

        Assert.Equal("""
            "configuration":{"status":"healthy"}
            """, await ConfigurationAsync(harness));
    }

    [Fact]
    public async Task A_Trusted_Proxy_request_without_the_header_is_warned_about_and_the_warning_clears_an_hour_later()
    {
        using AcmeServerHarness harness = ThroughProxy();
        harness.ForwardedFor = null;
        await GetAsync(harness, "/acme/directory");

        string raised = await ConfigurationAsync(harness);
        harness.Clock.Advance(TrustedProxyMonitor.QuietPeriod - TimeSpan.FromSeconds(1));
        string standing = await ConfigurationAsync(harness);
        harness.Clock.Advance(TimeSpan.FromSeconds(1));
        string cleared = await ConfigurationAsync(harness);

        Assert.Equal(
            """"
                "configuration":{"status":"healthy","warnings":[{"warning":"TrustedProxyWithoutForwardedFor","detail":"A request from the Trusted Proxy 192.0.2.5 arrived without a readable X-Forwarded-For, last at 2026-03-01T12:00:00Z, and was attributed to the proxy itself: rate limits count it against the proxy, and Audit Events name the proxy. Have the proxy set X-Forwarded-For to the client's address, written in full, on every request it forwards. This clears 60 minutes after the last such request."}]}
                """",
            raised);
        Assert.Equal(raised, standing);
        Assert.Equal("""
            "configuration":{"status":"healthy"}
            """, cleared);
    }

    [Theory]
    [InlineData("/health/live")]
    [InlineData("/HEALTH/ready")]
    public async Task A_Trusted_Proxy_probing_the_health_endpoints_without_the_header_is_no_warning(string path)
    {
        using AcmeServerHarness harness = ThroughProxy();
        harness.ForwardedFor = null;
        await GetAsync(harness, path);

        Assert.DoesNotContain("warnings", await ConfigurationAsync(harness), StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_header_from_an_address_not_on_the_list_is_warned_about_and_the_warning_clears_an_hour_later()
    {
        using AcmeServerHarness harness = Harness().WithList(TrustedProxies, Proxy);
        harness.ForwardedFor = [Client];
        await GetAsync(harness, "/acme/directory");

        string raised = await ConfigurationAsync(harness);
        harness.Clock.Advance(TrustedProxyMonitor.QuietPeriod);
        string cleared = await ConfigurationAsync(harness);

        Assert.Equal(
            """"
                "configuration":{"status":"healthy","warnings":[{"warning":"ForwardedForFromUnlistedAddress","detail":"A request from 203.0.113.10, which Acme:TrustedProxies does not list, carried X-Forwarded-For, last at 2026-03-01T12:00:00Z. The header was ignored and the request attributed to 203.0.113.10. If that is a reverse proxy in front of this ACME Server, add its address to Acme:TrustedProxies; otherwise the sender wrote the header itself. This clears 60 minutes after the last such request."}]}
                """",
            raised);
        Assert.Equal("""
            "configuration":{"status":"healthy"}
            """, cleared);
    }

    [Fact]
    public async Task The_header_from_a_connection_with_no_address_is_warned_about_as_from_an_unknown_address()
    {
        using AcmeServerHarness harness = ThroughProxy(Client);
        harness.RemoteIpAddress = null;
        await GetAsync(harness, "/acme/directory");

        Assert.Contains(
            "A request from an unknown address, which Acme:TrustedProxies does not list, carried X-Forwarded-For",
            await ConfigurationAsync(harness),
            StringComparison.Ordinal);
    }

    [Fact]
    public async Task Both_warnings_stand_together_beside_a_rejected_reload()
    {
        using AcmeServerHarness harness = ThroughProxy();
        harness.ForwardedFor = null;
        await GetAsync(harness, "/acme/directory");
        harness.RemoteIpAddress = IPAddress.Parse("203.0.113.10");
        harness.ForwardedFor = [Client];
        await GetAsync(harness, "/acme/directory");

        harness.ReloadList("Acme:Health:PermittedReadinessCallers", "192.0.2/24");
        string configuration = await ConfigurationAsync(harness);

        Assert.StartsWith("\"configuration\":{\"status\":\"degraded\",\"rejected\":", configuration, StringComparison.Ordinal);
        Assert.Contains("\"warnings\":[{\"warning\":\"TrustedProxyWithoutForwardedFor\"", configuration, StringComparison.Ordinal);
        Assert.Contains("{\"warning\":\"ForwardedForFromUnlistedAddress\"", configuration, StringComparison.Ordinal);
    }

    // The list itself.

    [Theory]
    [InlineData("0.0.0.0/0", "'0.0.0.0/0' covers every address")]
    [InlineData("::/0", "'::/0' covers every address")]
    [InlineData("10.0.0.0/16", "'10.0.0.0/16' is wider than a /24")]
    [InlineData("2001:db8::/48", "'2001:db8::/48' is wider than a /64")]
    [InlineData("::ffff:0:0/96", "'::ffff:0:0/96' is an IPv4 range written in its IPv4-mapped IPv6 form")]
    public void A_catch_all_or_a_range_too_wide_is_refused_at_startup(string entry, string failure)
    {
        using AcmeServerHarness harness = Harness().WithList(TrustedProxies, Proxy, entry);

        OptionsValidationException refused = Assert.Throws<OptionsValidationException>(harness.CreateClient);

        Assert.Contains($"Acme:TrustedProxies: {failure}", string.Join(" ", refused.Failures), StringComparison.Ordinal);
    }

    [Fact]
    public void A_list_written_as_a_plain_string_is_refused_at_startup()
    {
        using AcmeServerHarness harness = Harness().WithSetting(TrustedProxies, Proxy);

        OptionsValidationException refused = Assert.Throws<OptionsValidationException>(harness.CreateClient);

        Assert.Contains("Acme:TrustedProxies is a plain string", string.Join(" ", refused.Failures), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("0.0.0.0/0", "'0.0.0.0/0' covers every address")]
    [InlineData("10.0.0.0/8", "'10.0.0.0/8' is wider than a /24")]
    public async Task A_reload_with_a_catch_all_or_a_range_too_wide_is_rejected_with_4003_and_the_previous_list_stays_in_force(string entry, string failure)
    {
        using AcmeServerHarness harness = ThroughProxy(Client);
        using HttpClient warmUp = harness.CreateClient();

        harness.ReloadList(TrustedProxies, entry);
        AuditEvent created = await AccountCreatedAsync(harness);

        AuditEvent rejected = harness.AuditSink.One(AuditEvents.ConfigurationReloadRejected);
        Assert.Equal(TrustedProxies, rejected.Field(AuditFieldNames.Section));
        Assert.StartsWith($"Acme:TrustedProxies: {failure}", rejected.Field(AuditFieldNames.Failures), StringComparison.Ordinal);
        Assert.Equal(Client, created.Field(AuditFieldNames.SourceAddress));
    }

    // Review: the section a rejection names, sightings, strict hops, and the corners.

    [Fact]
    public async Task A_rejected_proxy_list_masks_only_itself_so_an_accepted_change_beside_it_is_recorded_and_readiness_names_the_setting()
    {
        // The setting sits directly under Acme; a rejection reported as the whole Acme section
        // would hide every other change of the same reload from 4002.
        using AcmeServerHarness harness = ThroughProxy(Client);
        using HttpClient warmUp = harness.CreateClient();
        harness.ReloadSettings(new Dictionary<string, string?>
        {
            [$"{TrustedProxies}:0"] = "0.0.0.0/0",
            ["Acme:RateLimiting:NewAccount:PermitLimit"] = "7",
        });

        string changes = harness.AuditSink.One(AuditEvents.ConfigurationReloaded).Field(AuditFieldNames.Changes)!;
        Assert.Contains("Acme:RateLimiting:NewAccount:PermitLimit", changes, StringComparison.Ordinal);
        Assert.DoesNotContain(TrustedProxies, changes, StringComparison.Ordinal);
        Assert.Equal(TrustedProxies, harness.AuditSink.One(AuditEvents.ConfigurationReloadRejected).Field(AuditFieldNames.Section));
        Assert.Contains("\"rejected\":[{\"section\":\"Acme:TrustedProxies\"", await ConfigurationAsync(harness), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_reload_that_removes_the_proxy_attributes_its_next_request_to_the_proxy()
    {
        using AcmeServerHarness harness = ThroughProxy(Client);
        using HttpClient warmUp = harness.CreateClient();

        harness.ReloadList(TrustedProxies, "192.0.2.99");
        AuditEvent created = await AccountCreatedAsync(harness);

        Assert.Equal(Proxy, created.Field(AuditFieldNames.SourceAddress));
        Assert.Equal(string.Empty, created.Field(AuditFieldNames.ProxyAddress));
    }

    [Theory]
    [InlineData(TrustedProxyMonitor.TrustedProxyWithoutForwardedFor)]
    [InlineData(TrustedProxyMonitor.ForwardedForFromUnlistedAddress)]
    public async Task The_last_sighting_wins_and_the_warning_stands_an_hour_after_it(string warning)
    {
        bool withoutHeader = warning == TrustedProxyMonitor.TrustedProxyWithoutForwardedFor;
        using AcmeServerHarness harness = Harness().WithList(TrustedProxies, Proxy, "192.0.2.6");
        harness.ForwardedFor = withoutHeader ? null : [Client];
        harness.RemoteIpAddress = IPAddress.Parse(withoutHeader ? Proxy : "203.0.113.20");
        await GetAsync(harness, "/acme/directory");

        harness.Clock.Advance(TimeSpan.FromMinutes(30));
        harness.RemoteIpAddress = IPAddress.Parse(withoutHeader ? "192.0.2.6" : "203.0.113.21");
        await GetAsync(harness, "/acme/directory");

        harness.Clock.Advance(TimeSpan.FromMinutes(31));
        string standing = await ConfigurationAsync(harness);
        harness.Clock.Advance(TimeSpan.FromMinutes(29));
        string cleared = await ConfigurationAsync(harness);

        Assert.Contains($"\"warning\":\"{warning}\"", standing, StringComparison.Ordinal);
        Assert.Contains(withoutHeader ? "Trusted Proxy 192.0.2.6 " : "A request from 203.0.113.21,", standing, StringComparison.Ordinal);
        Assert.DoesNotContain(withoutHeader ? $"Trusted Proxy {Proxy} " : "203.0.113.20", standing, StringComparison.Ordinal);
        Assert.Contains("last at 2026-03-01T12:30:00Z", standing, StringComparison.Ordinal);
        Assert.DoesNotContain("warnings", cleared, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("10.1")]
    [InlineData("010.0.0.1")]
    [InlineData("0x7f.1")]
    [InlineData("10.1:443")]
    public async Task A_last_hop_not_written_in_full_is_unreadable_and_attributed_to_the_proxy(string forwardedFor)
    {
        // IPEndPoint reads '10.1' as 10.0.0.1, '010.0.0.1' as 8.0.0.1 and '0x7f.1' as 127.0.0.1;
        // the list refuses those forms, and so does the header.
        using AcmeServerHarness harness = ThroughProxy(forwardedFor);

        AuditEvent created = await AccountCreatedAsync(harness);

        Assert.Equal(Proxy, created.Field(AuditFieldNames.SourceAddress));
        Assert.Equal(string.Empty, created.Field(AuditFieldNames.ProxyAddress));
    }

    [Fact]
    public async Task An_unbracketed_IPv6_last_hop_with_a_port_is_read_as_the_address_it_also_is()
    {
        // '2001:db8::1:443' is a valid IPv6 address, so a port written after an unbracketed IPv6
        // address cannot be told apart; the User Guide has the proxy write it bare or bracketed.
        using AcmeServerHarness harness = ThroughProxy("2001:db8::1:443");

        AuditEvent created = await AccountCreatedAsync(harness);

        Assert.Equal("2001:db8::1:443", created.Field(AuditFieldNames.SourceAddress));
        Assert.Equal(Proxy, created.Field(AuditFieldNames.ProxyAddress));
    }

    [Theory]
    [InlineData("2001:db8:77::1", "2001:db8:77::2", HttpStatusCode.TooManyRequests)]
    [InlineData("2001:db8:77::1", "2001:db8:78::1", HttpStatusCode.Created)]
    [InlineData(Client, "::ffff:" + Client, HttpStatusCode.TooManyRequests)]
    public async Task Forwarded_clients_are_counted_per_IPv6_64_and_an_IPv4_mapped_one_as_its_IPv4(string first, string second, HttpStatusCode expected)
    {
        using AcmeServerHarness harness = ThroughProxy(first).WithSetting("Acme:RateLimiting:NewAccount:PermitLimit", "1");
        using AcmeTestClient firstClient = new(harness);
        using AcmeTestClient secondClient = new(harness);

        AcmeResponse firstResponse = await firstClient.RegisterAsync(TestContext.Current.CancellationToken);
        harness.ForwardedFor = [second];
        AcmeResponse secondResponse = await secondClient.RegisterAsync(TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, firstResponse.StatusCode);
        Assert.Equal(expected, secondResponse.StatusCode);
    }

    [Fact]
    public async Task A_proxy_connecting_with_a_zone_is_trusted_by_its_address_and_a_last_hop_with_a_zone_is_recorded_as_rendered()
    {
        using AcmeServerHarness harness = Harness().WithList(TrustedProxies, "fe80::5");
        harness.RemoteIpAddress = IPAddress.Parse("fe80::5%7");
        harness.ForwardedFor = ["fe80::1%12"];

        AuditEvent created = await AccountCreatedAsync(harness);

        Assert.Equal("fe80::1%12", created.Field(AuditFieldNames.SourceAddress));
        Assert.Equal("fe80::5%7", created.Field(AuditFieldNames.ProxyAddress));
    }

    [Fact]
    public async Task The_header_from_an_unlisted_sender_to_the_Liveness_Endpoint_is_warned_about()
    {
        using AcmeServerHarness harness = Harness().WithList(TrustedProxies, Proxy);
        harness.ForwardedFor = [Client];
        await GetAsync(harness, "/health/live");

        Assert.Contains(TrustedProxyMonitor.ForwardedForFromUnlistedAddress, await ConfigurationAsync(harness), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_Trusted_Proxy_forwarding_to_the_Liveness_Endpoint_with_the_header_raises_no_warning()
    {
        using AcmeServerHarness harness = ThroughProxy(Client);
        await GetAsync(harness, "/health/live");

        Assert.DoesNotContain("warnings", await ConfigurationAsync(harness), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(Client)]
    [InlineData("")]
    public async Task Without_a_list_an_own_host_readiness_request_carrying_the_header_is_refused(string forwardedFor)
    {
        using AcmeServerHarness harness = Harness();
        harness.RemoteIpAddress = IPAddress.Loopback;
        harness.ForwardedFor = [forwardedFor];

        Assert.Equal(HttpStatusCode.Forbidden, await GetAsync(harness, AcmeTestClient.ReadinessUrl));
    }

    [Fact]
    public async Task Repeated_failures_through_the_proxy_name_the_Client_Address_in_the_Admin_Event()
    {
        using AcmeServerHarness harness = ThroughProxy(Client).WithList("Acme:Validation:RetryDelays").WithSetting("Acme:AdminEvents:ClientFailuresInARow", "3");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        for (int attempt = 0; attempt < 3; attempt++)
        {
            await client.StartHttpChallengeAsync(DnsName, TestContext.Current.CancellationToken);
            await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
            harness.Clock.Advance(TimeSpan.FromMinutes(1));
        }

        AdminEvent failing = Assert.Single(harness.AdminEventSink.Of(AdminEvents.ValidationFailing));
        Assert.Equal(Client, failing.Field(AdminFieldNames.SourceAddress));
    }

    [Fact]
    public async Task The_duplicate_certificate_log_line_names_the_client_through_the_proxy()
    {
        using AcmeServerHarness harness = ThroughProxy(Client)
            .WithSetting("Acme:RateLimiting:DuplicateCertificate:Count", "1")
            .WithSetting("Logging:LogLevel:Default", "Information");
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        await client.ObtainCertificateAsync(harness, key, TestContext.Current.CancellationToken, DnsName);

        await client.NewOrderAsync(AcmeTestClient.OrderPayload(null, null, [("dns", DnsName)]), TestContext.Current.CancellationToken);

        Assert.Single(
            harness.Log.Entries,
            entry => entry.Message.Contains("DuplicateCertificate rate limit refused", StringComparison.Ordinal)
                && entry.Message.Contains($" from {Client} through Trusted Proxy {Proxy}: ", StringComparison.Ordinal));
    }

    [Fact]
    public async Task No_request_attribute_carries_the_proxy_address()
    {
        using AcmeServerHarness harness = ThroughProxy(Client).WithSetting("Acme:Issuance:RecordClientInRequest", "true");
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();

        await client.ObtainCertificateAsync(harness, key, TestContext.Current.CancellationToken, DnsName);

        CertificateSubmission submission = harness.CertificationAuthorityClient.Submissions[^1];
        Assert.DoesNotContain(submission.Attributes!, attribute => attribute.Value.Contains(Proxy, StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("0.0.0.0/1", "'0.0.0.0/1' is wider than a /24")]
    [InlineData("::/1", "'::/1' is wider than a /64")]
    [InlineData("::ffff:0.0.0.0/96", "'::ffff:0.0.0.0/96' is an IPv4 range written in its IPv4-mapped IPv6 form")]
    public void Half_of_every_address_or_the_dotted_mapped_catch_all_is_refused_at_startup(string entry, string failure)
    {
        using AcmeServerHarness harness = Harness().WithList(TrustedProxies, entry);

        OptionsValidationException refused = Assert.Throws<OptionsValidationException>(harness.CreateClient);

        Assert.Contains($"Acme:TrustedProxies: {failure}", string.Join(" ", refused.Failures), StringComparison.Ordinal);
    }

    // The maintainer's decisions on the review.

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("::1")]
    [InlineData("127.0.0.0/24")]
    [InlineData("192.0.2.77")]
    [InlineData("192.0.2.0/24")]
    public void A_loopback_or_own_host_entry_is_refused_at_startup(string entry)
    {
        using AcmeServerHarness harness = Harness().WithList(TrustedProxies, entry);
        harness.HostAddresses.Addresses.Add(IPAddress.Parse("192.0.2.77"));

        OptionsValidationException refused = Assert.Throws<OptionsValidationException>(harness.CreateClient);

        string failures = string.Join(" ", refused.Failures);
        Assert.Contains($"Acme:TrustedProxies: '{entry}' covers ", failures, StringComparison.Ordinal);
        Assert.Contains("a proxy on the ACME Host itself is not supported", failures, StringComparison.Ordinal);
        Assert.Contains("Behind a reverse proxy", failures, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("::ffff:192.0.2.77", "192.0.2.77")]
    [InlineData("fe80::1%4", "fe80::1")]
    public void An_entry_covering_a_host_address_in_another_form_is_refused_at_startup(string hostAddress, string entry)
    {
        // The host's addresses are compared as hosts are: an IPv4-mapped one as its IPv4, a zone dropped.
        using AcmeServerHarness harness = Harness().WithList(TrustedProxies, entry);
        harness.HostAddresses.Addresses.Add(IPAddress.Parse(hostAddress));

        OptionsValidationException refused = Assert.Throws<OptionsValidationException>(harness.CreateClient);

        Assert.Contains($"Acme:TrustedProxies: '{entry}' covers ", string.Join(" ", refused.Failures), StringComparison.Ordinal);
    }

    [Fact]
    public void A_host_whose_addresses_cannot_be_read_refuses_a_proxy_list_at_startup_naming_the_cause()
    {
        using AcmeServerHarness harness = Harness().WithList(TrustedProxies, Proxy);
        harness.HostAddresses.Failure = new NetworkInformationException(5);

        OptionsValidationException refused = Assert.Throws<OptionsValidationException>(harness.CreateClient);

        Assert.Contains(
            "Acme:TrustedProxies: the addresses of this host could not be read, so no entry can be checked against them (",
            string.Join(" ", refused.Failures),
            StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_reload_on_a_host_whose_addresses_cannot_be_read_is_rejected_with_4003_and_the_previous_list_stays_in_force()
    {
        using AcmeServerHarness harness = ThroughProxy(Client);
        using HttpClient warmUp = harness.CreateClient();

        harness.HostAddresses.Failure = new NetworkInformationException(5);
        harness.ReloadList(TrustedProxies, "192.0.2.6");
        harness.HostAddresses.Failure = null;
        AuditEvent created = await AccountCreatedAsync(harness);

        Assert.Contains(
            "the addresses of this host could not be read",
            harness.AuditSink.One(AuditEvents.ConfigurationReloadRejected).Field(AuditFieldNames.Failures),
            StringComparison.Ordinal);
        Assert.Equal(Client, created.Field(AuditFieldNames.SourceAddress));
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("192.0.2.77")]
    public async Task A_reload_with_a_loopback_or_own_host_entry_is_rejected_with_4003_and_the_previous_list_stays_in_force(string entry)
    {
        using AcmeServerHarness harness = ThroughProxy(Client);
        harness.HostAddresses.Addresses.Add(IPAddress.Parse("192.0.2.77"));
        using HttpClient warmUp = harness.CreateClient();

        harness.ReloadList(TrustedProxies, entry);
        AuditEvent created = await AccountCreatedAsync(harness);

        Assert.Contains("a proxy on the ACME Host itself is not supported", harness.AuditSink.One(AuditEvents.ConfigurationReloadRejected).Field(AuditFieldNames.Failures), StringComparison.Ordinal);
        Assert.Equal(Client, created.Field(AuditFieldNames.SourceAddress));
    }

    [Theory]
    [InlineData("X-Forwarded-For", "192.0.2.17")]
    [InlineData("Forwarded", "for=192.0.2.17")]
    [InlineData("X-Real-IP", "192.0.2.17")]
    [InlineData("X-Forwarded-Host", "acme.example.test")]
    [InlineData("X-Forwarded-Proto", "https")]
    [InlineData("Via", "1.1 proxy")]
    [InlineData("via", "1.0 fred")]
    public async Task Readiness_is_refused_to_a_request_carrying_any_forwarding_header(string header, string value)
    {
        using AcmeServerHarness harness = Harness();
        harness.RemoteIpAddress = IPAddress.Loopback;
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        using HttpClient client = harness.CreateClient();
        using HttpRequestMessage request = new(HttpMethod.Get, AcmeTestClient.ReadinessUrl);
        request.Headers.TryAddWithoutValidation(header, value);

        using HttpResponseMessage refused = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Contains(
            "The Readiness Report is never served to a request carrying a forwarding header",
            await refused.Content.ReadAsStringAsync(TestContext.Current.CancellationToken),
            StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("unknown")]
    [InlineData("garbage, 198.51.100.7, ###")]
    [InlineData("010.0.0.1")]
    [InlineData("")]
    public async Task An_unreadable_last_hop_from_a_Trusted_Proxy_is_warned_about_and_attributed_to_the_proxy(string forwardedFor)
    {
        using AcmeServerHarness harness = ThroughProxy(forwardedFor);

        AuditEvent created = await AccountCreatedAsync(harness);
        string configuration = await ConfigurationAsync(harness);

        Assert.Equal(Proxy, created.Field(AuditFieldNames.SourceAddress));
        Assert.Contains($"\"warning\":\"{TrustedProxyMonitor.TrustedProxyWithoutForwardedFor}\"", configuration, StringComparison.Ordinal);
        Assert.Contains("without a readable X-Forwarded-For", configuration, StringComparison.Ordinal);
    }

    [Fact]
    public async Task With_no_list_the_header_from_any_sender_raises_no_warning()
    {
        using AcmeServerHarness harness = Harness();
        harness.ForwardedFor = [Client];
        await GetAsync(harness, "/acme/directory");

        Assert.DoesNotContain("warnings", await ConfigurationAsync(harness), StringComparison.Ordinal);
    }

    [Fact]
    public void A_list_that_covers_no_address_of_this_host_is_valid()
    {
        // Every consumer of the validator, the start and the reload gate alike, is handed a success.
        using AcmeServerHarness harness = Harness();
        TrustedProxyOptionsValidator validator = Assert.Single(harness.Services.GetServices<IValidateOptions<TrustedProxyOptions>>().OfType<TrustedProxyOptionsValidator>());

        ValidateOptionsResult result = validator.Validate(Options.DefaultName, new TrustedProxyOptions { TrustedProxies = [Proxy, "2001:db8:5::/64"] });

        Assert.True(result.Succeeded);
        Assert.False(result.Failed);
    }
}
