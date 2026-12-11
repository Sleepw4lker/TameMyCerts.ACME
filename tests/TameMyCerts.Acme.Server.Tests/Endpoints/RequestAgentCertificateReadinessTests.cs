using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// What readiness says about the Request Agent Certificates a deployment depends on.
/// </summary>
/// <remarks>
/// This is the one part of the ACME Server that stops working on a date rather than for a reason,
/// and the one an autoenrolled renewal can quietly disarm by rebuilding a private key's permissions
/// without the identity this server runs as. Both have to be visible before they are visible as
/// failed Orders.
/// </remarks>
public sealed class RequestAgentCertificateReadinessTests
{
    private const string CertificationAuthorityName = "CONTOSO-ISSUING-CA";
    private const string TemplateName = "AcmeWebServer";

    private static AcmeServerHarness Harness(int signatureCount = 1) =>
        new AcmeServerHarness().WithCertificationAuthority(
            CertificationAuthorityName,
            new CertificateTemplateSpec(TemplateName) { RequestAgentSignatureCount = signatureCount });

    private static async Task<string> ReadinessAsync(AcmeServerHarness harness, CancellationToken cancellationToken)
    {
        await harness.RunAllCyclesAsync(cancellationToken);

        return (await AcmeTestClient.ReadinessAsync(harness, cancellationToken)).Body;
    }

    /// <summary>A Request Agent Certificate in the store, valid from an hour ago until the given moment.</summary>
    private static void Add(AcmeServerHarness harness, string thumbprint, DateTime notAfter, bool privateKeyAccessible = true)
    {
        DateTime now = harness.Clock.GetUtcNow().UtcDateTime;

        harness.RequestAgentCertificates.Candidates.Add(new RequestAgentCertificate(
            thumbprint,
            now.AddHours(-1),
            notAfter,
            new HashSet<string>([RequestAgentCertificateSelection.CertificateRequestAgentPolicy], StringComparer.Ordinal),
            new HashSet<string>(StringComparer.Ordinal),
            PermitsDigitalSignature: true,
            privateKeyAccessible));
    }

    [Fact]
    public async Task A_deployment_whose_templates_demand_no_signature_has_no_such_member_in_the_report()
    {
        // The report looks exactly as it did before this existed, so a monitor written against it
        // does not have to learn about a feature the deployment does not use.
        using AcmeServerHarness harness = Harness(signatureCount: 0);
        Add(harness, "AGENTTHUMB", harness.Clock.GetUtcNow().UtcDateTime.AddYears(1));

        string body = await ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.StartsWith("""{"status":"healthy",""", body);
        Assert.Contains("\"certificateTemplate\":\"AcmeWebServer\"", body);
        Assert.DoesNotContain("\"requestAgentCertificates\":", body);
    }

    [Fact]
    public async Task The_certificate_in_use_is_reported_with_its_thumbprint_and_what_it_has_left()
    {
        using AcmeServerHarness harness = Harness();
        Add(harness, "AGENTTHUMB", harness.Clock.GetUtcNow().UtcDateTime.AddDays(90));

        Assert.Contains(
            """
            "requestAgentCertificates":[{"certificationAuthority":"CONTOSO-ISSUING-CA","certificateTemplate":"AcmeWebServer","status":"healthy","thumbprint":"AGENTTHUMB","expiresAt":"2026-05-30T12:00:00Z","remainingSeconds":7776000}]
            """.Trim(),
            await ReadinessAsync(harness, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_certificate_inside_the_warning_window_degrades_the_report_rather_than_failing_it()
    {
        // The other Directory Endpoints are unaffected, so the node keeps taking traffic: an
        // expiring Request Agent Certificate is something to act on, never a reason to pull a node
        // out of rotation (ADR 0028).
        using AcmeServerHarness harness = Harness();
        Add(harness, "AGENTTHUMB", harness.Clock.GetUtcNow().UtcDateTime.AddDays(3));

        string body = await ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.StartsWith("""{"status":"degraded",""", body);
        Assert.Contains("""expires at 2026-03-04T12:00:00Z""", body);
        Assert.Contains("Every Order for this Certificate Template fails once it has.", body);
    }

    [Fact]
    public async Task The_warning_window_is_configurable()
    {
        using AcmeServerHarness harness = Harness()
            .WithSetting("Acme:Health:RequestAgentCertificateExpiryWarning", "1.00:00:00");
        Add(harness, "AGENTTHUMB", harness.Clock.GetUtcNow().UtcDateTime.AddDays(3));

        string body = await ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.StartsWith("""{"status":"healthy",""", body);
        Assert.DoesNotContain("expires at", body);
    }

    [Fact]
    public async Task A_newer_certificate_whose_private_key_cannot_be_read_is_reported_while_the_older_one_still_signs()
    {
        // What an autoenrolled renewal looks like: issuance carries on, and nothing else would say
        // so until the certificate in use expired.
        using AcmeServerHarness harness = Harness();
        DateTime now = harness.Clock.GetUtcNow().UtcDateTime;
        Add(harness, "INUSE", now.AddDays(300));
        harness.RequestAgentCertificates.Candidates.Add(new RequestAgentCertificate(
            "RENEWED",
            now,
            now.AddDays(700),
            new HashSet<string>([RequestAgentCertificateSelection.CertificateRequestAgentPolicy], StringComparer.Ordinal),
            new HashSet<string>(StringComparer.Ordinal),
            PermitsDigitalSignature: true,
            PrivateKeyAccessible: false));

        string body = await ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.StartsWith("""{"status":"degraded",""", body);
        Assert.Contains("""thumbprint":"INUSE""", body);
        Assert.Contains("A newer Request Agent Certificate (RENEWED) is being passed over", body);
        Assert.Contains("rebuilds a key's permissions from the Certificate Template", body);
    }

    [Fact]
    public async Task A_template_demanding_a_signature_with_no_certificate_at_all_is_not_listed_because_it_is_not_Servable()
    {
        // Such a template is like every other the Certification Authority publishes without
        // meaning it for ACME clients: discovery names its defect, and nothing here degrades. It is
        // the only template, so discovery is unhealthy on top (ADR 0055), and the member is absent.
        using AcmeServerHarness harness = Harness();

        string body = await ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.StartsWith("""{"status":"unhealthy",""", body);
        Assert.DoesNotContain("\"requestAgentCertificates\":", body);
        Assert.Contains(""""defect":"RequestAgentCertificateUnavailable"""", body);
    }

    [Fact]
    public async Task A_template_whose_required_issuance_policy_no_certificate_carries_is_reported_with_that_defect()
    {
        // The Request Agent Certificate is in the store and would sign, but the template's
        // Issuance Requirements name an issuance policy it was not issued under: every submission
        // would be rejected by the Certification Authority, so the template is not Servable.
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            CertificationAuthorityName,
            new CertificateTemplateSpec(TemplateName)
            {
                RequestAgentSignatureCount = 1,
                RequestAgentIssuancePolicies = ["1.3.6.1.4.1.311.21.8.1.2.3.4.5.6.402"],
            });
        Add(harness, "AGENTTHUMB", harness.Clock.GetUtcNow().UtcDateTime.AddYears(1));

        string body = await ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.DoesNotContain("\"requestAgentCertificates\":", body);
        Assert.Contains(""""defect":"RequestAgentIssuancePolicyNotCarried"""", body);
    }

    [Fact]
    public async Task A_signature_demanding_template_that_was_never_meant_for_ACME_clients_leaves_the_report_healthy()
    {
        // The lab case: an NDES template alongside a plain one, and no Request Agent Certificate on
        // the host. Alerting on status has to keep working.
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            CertificationAuthorityName,
            new CertificateTemplateSpec(TemplateName),
            new CertificateTemplateSpec("NdesDevice") { RequestAgentSignatureCount = 1 });

        string body = await ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.StartsWith("""{"status":"healthy",""", body);
        Assert.DoesNotContain("\"requestAgentCertificates\":", body);
        Assert.Contains(""""certificateTemplate":"NdesDevice"""", body);
        Assert.Contains(""""defect":"RequestAgentCertificateUnavailable"""", body);
    }

    [Fact]
    public async Task A_certificate_near_expiry_is_not_reported_for_a_template_that_is_not_Servable_for_another_reason()
    {
        // The template has a certificate selected, inside the warning window, but the Enroll
        // permission is missing: it is not served, so its certificate is nobody's concern yet.
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            CertificationAuthorityName,
            new CertificateTemplateSpec(TemplateName),
            new CertificateTemplateSpec("Signing") { RequestAgentSignatureCount = 1, EnrollPermitted = false });
        Add(harness, "AGENTTHUMB", harness.Clock.GetUtcNow().UtcDateTime.AddDays(3));

        string body = await ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.StartsWith("""{"status":"healthy",""", body);
        Assert.DoesNotContain("\"requestAgentCertificates\":", body);
        Assert.DoesNotContain("expires at", body);
        Assert.Contains(""""defect":"EnrollPermissionMissing"""", body);
    }

    [Fact]
    public async Task Both_concerns_about_one_certificate_are_reported_together()
    {
        using AcmeServerHarness harness = Harness();
        DateTime now = harness.Clock.GetUtcNow().UtcDateTime;
        Add(harness, "INUSE", now.AddDays(3));
        harness.RequestAgentCertificates.Candidates.Add(new RequestAgentCertificate(
            "RENEWED",
            now,
            now.AddDays(700),
            new HashSet<string>([RequestAgentCertificateSelection.CertificateRequestAgentPolicy], StringComparer.Ordinal),
            new HashSet<string>(StringComparer.Ordinal),
            PermitsDigitalSignature: true,
            PrivateKeyAccessible: false));

        string body = await ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Contains(
            """
            "thumbprint":"INUSE","expiresAt":"2026-03-04T12:00:00Z","remainingSeconds":259200,"detail":"The Request Agent Certificate in use expires at 2026-03-04T12:00:00Z. Every Order for this Certificate Template fails once it has. A newer Request Agent Certificate (RENEWED) is being passed over because its private key cannot be read. An autoenrolled renewal rebuilds a key's permissions from the Certificate Template, so a permission granted by hand is lost at each renewal: grant this ACME Server's identity Read on that key, or set the permissions on the template that issues it."}]
            """.Trim(),
            body);
    }

    /// <summary>A certificate in the store, described by the facts the in-store member reports.</summary>
    private static void AddToStore(
        AcmeServerHarness harness,
        string thumbprint,
        DateTime notBefore,
        DateTime notAfter,
        IReadOnlyList<string> applicationPolicies,
        IReadOnlyList<string>? issuancePolicies = null,
        bool privateKeyAccessible = true) =>
        harness.RequestAgentCertificates.Candidates.Add(new RequestAgentCertificate(
            thumbprint,
            notBefore,
            notAfter,
            new HashSet<string>(applicationPolicies, StringComparer.Ordinal),
            new HashSet<string>(issuancePolicies ?? [], StringComparer.Ordinal),
            PermitsDigitalSignature: true,
            privateKeyAccessible));

    [Fact]
    public async Task Every_Request_Agent_Certificate_in_the_store_is_listed_before_any_template_requires_a_signature()
    {
        // What the administrator confirms before setting the requirement: the certificate is in the
        // machine store and its private key opens. Expired and not-yet-valid certificates are listed
        // too, newest first, and a certificate without the Certificate Request Agent usage is not.
        using AcmeServerHarness harness = Harness(signatureCount: 0);
        DateTime now = harness.Clock.GetUtcNow().UtcDateTime;
        string agent = RequestAgentCertificateSelection.CertificateRequestAgentPolicy;
        AddToStore(harness, "EXPIRED", now.AddYears(-2), now.AddDays(-1), [agent]);
        AddToStore(
            harness,
            "CURRENT",
            now.AddHours(-1),
            now.AddYears(1),
            ["1.3.6.1.5.5.7.3.2", agent],
            issuancePolicies: ["1.3.6.1.4.1.311.21.8.9.2", "1.3.6.1.4.1.311.21.8.9.1"]);
        AddToStore(harness, "NOTYETVALID", now.AddDays(1), now.AddYears(2), [agent]);
        AddToStore(harness, "WEBSERVER", now.AddDays(2), now.AddYears(1), ["1.3.6.1.5.5.7.3.1"]);

        string body = await ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.DoesNotContain("WEBSERVER", body);
        Assert.Contains(
            """
            "requestAgentCertificatesInStore":[{"thumbprint":"NOTYETVALID","notBefore":"2026-03-02T12:00:00Z","notAfter":"2028-03-01T12:00:00Z","applicationPolicies":["1.3.6.1.4.1.311.20.2.1"],"issuancePolicies":[],"privateKeyOpens":true},{"thumbprint":"CURRENT","notBefore":"2026-03-01T11:00:00Z","notAfter":"2027-03-01T12:00:00Z","applicationPolicies":["1.3.6.1.4.1.311.20.2.1","1.3.6.1.5.5.7.3.2"],"issuancePolicies":["1.3.6.1.4.1.311.21.8.9.1","1.3.6.1.4.1.311.21.8.9.2"],"privateKeyOpens":true},{"thumbprint":"EXPIRED","notBefore":"2024-03-01T12:00:00Z","notAfter":"2026-02-28T12:00:00Z","applicationPolicies":["1.3.6.1.4.1.311.20.2.1"],"issuancePolicies":[],"privateKeyOpens":true}]}
            """.Trim(),
            body);
    }

    [Fact]
    public async Task A_certificate_in_the_store_whose_private_key_does_not_open_says_so_and_degrades_nothing()
    {
        // #267's rule: a host that merely holds such a certificate is not a fault, however unusable
        // the certificate is. The entry is a fact for the administrator, not a state.
        using AcmeServerHarness harness = Harness(signatureCount: 0);
        Add(harness, "NOKEY", harness.Clock.GetUtcNow().UtcDateTime.AddDays(3), privateKeyAccessible: false);

        string body = await ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.StartsWith("""{"status":"healthy",""", body);
        Assert.Contains(""""thumbprint":"NOKEY","""", body);
        Assert.Contains(""""privateKeyOpens":false}]}"""", body);
        Assert.DoesNotContain("\"requestAgentCertificates\":", body);
    }

    [Fact]
    public async Task The_store_listing_sits_beside_the_per_template_entries_and_names_no_template()
    {
        using AcmeServerHarness harness = Harness();
        Add(harness, "AGENTTHUMB", harness.Clock.GetUtcNow().UtcDateTime.AddDays(90));

        string body = await ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.StartsWith("""{"status":"healthy",""", body);
        Assert.Contains(
            """
            "remainingSeconds":7776000}],"requestAgentCertificatesInStore":[{"thumbprint":"AGENTTHUMB","notBefore":"2026-03-01T11:00:00Z","notAfter":"2026-05-30T12:00:00Z","applicationPolicies":["1.3.6.1.4.1.311.20.2.1"],"issuancePolicies":[],"privateKeyOpens":true}]}
            """.Trim(),
            body);
    }

    [Fact]
    public async Task Certificates_starting_together_are_listed_by_expiry_and_then_by_thumbprint()
    {
        // The order selection ranks them in, so that two nodes reading the same store report the
        // same list.
        using AcmeServerHarness harness = Harness(signatureCount: 0);
        DateTime now = harness.Clock.GetUtcNow().UtcDateTime;
        string agent = RequestAgentCertificateSelection.CertificateRequestAgentPolicy;
        AddToStore(harness, "BBBB", now.AddHours(-1), now.AddYears(1), [agent]);
        AddToStore(harness, "SHORTER", now.AddHours(-1), now.AddDays(30), [agent]);
        AddToStore(harness, "AAAA", now.AddHours(-1), now.AddYears(1), [agent]);

        string body = await ReadinessAsync(harness, TestContext.Current.CancellationToken);

        int first = body.IndexOf("\"AAAA\"", StringComparison.Ordinal);
        int second = body.IndexOf("\"BBBB\"", StringComparison.Ordinal);
        int third = body.IndexOf("\"SHORTER\"", StringComparison.Ordinal);

        Assert.True(first > 0 && first < second && second < third, body);
    }

    [Fact]
    public async Task A_store_without_a_Request_Agent_Certificate_leaves_the_member_out()
    {
        // The report looks exactly as it did before the member existed.
        using AcmeServerHarness harness = Harness(signatureCount: 0);
        DateTime now = harness.Clock.GetUtcNow().UtcDateTime;
        AddToStore(harness, "WEBSERVER", now.AddHours(-1), now.AddYears(1), ["1.3.6.1.5.5.7.3.1"]);

        string body = await ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.StartsWith("""{"status":"healthy",""", body);
        Assert.Contains("\"certificateTemplate\":\"AcmeWebServer\"", body);
        Assert.DoesNotContain("requestAgentCertificatesInStore", body);
        Assert.DoesNotContain("WEBSERVER", body);
    }

    [Fact]
    public async Task A_store_that_cannot_be_read_leaves_the_member_out()
    {
        using AcmeServerHarness harness = Harness(signatureCount: 0);
        Add(harness, "AGENTTHUMB", harness.Clock.GetUtcNow().UtcDateTime.AddYears(1));
        harness.RequestAgentCertificates.ReadFailure = new InvalidOperationException("The store could not be opened.");

        string body = await ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.StartsWith("""{"status":"healthy",""", body);
        Assert.DoesNotContain("requestAgentCertificatesInStore", body);
    }

    [Fact]
    public async Task A_certificate_expiring_exactly_at_the_end_of_the_warning_window_is_reported()
    {
        // The window is how long before expiry readiness starts reporting, so its first moment
        // counts.
        using AcmeServerHarness harness = Harness();
        Add(harness, "AGENTTHUMB", harness.Clock.GetUtcNow().UtcDateTime.AddDays(14));

        string body = await ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.StartsWith("""{"status":"degraded",""", body);
        Assert.Contains("The Request Agent Certificate in use expires at 2026-03-15T12:00:00Z.", body);
    }
}
