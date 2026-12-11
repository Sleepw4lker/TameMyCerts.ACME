using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// How many calls the ACME Server has in flight to one Certification Authority at once: four,
/// the rest waiting without a thread for at most ten seconds, then another Certification
/// Authority or a 503 with <c>Retry-After</c> and nothing sent (ADR 0061). The probes are not
/// among the calls limited.
/// </summary>
public sealed class CertificationAuthorityCallLimitTests
{
    private const string Contoso = "CONTOSO-ISSUING-CA";
    private const string Fabrikam = "FABRIKAM-ISSUING-CA";
    private const string RevokeCertUrl = AcmeServerHarness.BaseUrl + "/acme/revoke-cert";

    private static readonly TimeSpan s_patience = TimeSpan.FromSeconds(30);
    private static readonly string s_contoso = AcmeServerHarness.ConfigurationStringOf(Contoso);

    private static AcmeServerHarness Harness(params string[] certificationAuthorities) =>
        certificationAuthorities.Aggregate(
            new AcmeServerHarness()
                // Many accounts and orders from one address, to see how many calls reach a Certification Authority.
                .WithSetting("Acme:RateLimiting:Enabled", "false"),
            (harness, name) => harness.WithCertificationAuthority(name, new CertificateTemplateSpec("AcmeWebServer")));

    private static CertificationAuthorityCallLimit Limit(AcmeServerHarness harness) =>
        harness.Services.GetRequiredService<CertificationAuthorityCallLimit>();

    /// <summary>Holds every place there is in the calls to a Certification Authority, as four hung calls would.</summary>
    private static Task<List<IDisposable>> HoldEveryPlaceAsync(AcmeServerHarness harness, string configurationString) =>
        HoldPlacesAsync(harness, configurationString, CertificationAuthorityCallLimit.MaximumConcurrentCalls);

    private static async Task<List<IDisposable>> HoldPlacesAsync(AcmeServerHarness harness, string configurationString, int count)
    {
        List<IDisposable> held = [];

        for (int place = 0; place < count; place++)
        {
            held.Add(await Limit(harness).EnterAsync(configurationString, TestContext.Current.CancellationToken));
        }

        return held;
    }

    private static void Release(List<IDisposable> held) => held.ForEach(place => place.Dispose());

    /// <summary>Lets the ten seconds a caller waits for a place pass, a second at a time, until it has been answered.</summary>
    private static async Task<T> AfterTheWaitAsync<T>(AcmeServerHarness harness, Task<T> waiting)
    {
        // The wait's timer starts when the caller starts waiting, which is not a moment a test can
        // see; time passes until the caller has been answered, and no longer.
        while (!waiting.IsCompleted)
        {
            harness.Clock.Advance(TimeSpan.FromSeconds(1));
            await Task.Delay(10, TestContext.Current.CancellationToken);
        }

        return await waiting;
    }

    private static async Task<(AcmeTestClient Client, AcmeResponse Order, byte[] Csr)> ReadyOrderAsync(AcmeServerHarness harness, string dnsName)
    {
        AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", dnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();

        return (client, order, CertificateSigningRequests.WithoutSubject(key, dnsName));
    }

    private static async Task<string> OrderStatusAsync(AcmeTestClient client, AcmeResponse order) =>
        RawJson.Text((await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken)).Body, "status");

    [Fact]
    public async Task A_finalize_in_flight_holds_one_of_the_four_places_until_the_Certification_Authority_has_answered()
    {
        // The concurrent proof is the gate's own (CertificationAuthorityCallLimitTests in the
        // domain tests): the fast suite's database is one connection and cannot serve two requests
        // at once. Here the finalize is the only request, and the place it holds is counted.
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness(Contoso);
        TaskCompletionSource inSubmit = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        harness.CertificationAuthorityClient.WhileSubmitting = _ =>
        {
            inSubmit.SetResult();

            return release.Task;
        };
        (AcmeTestClient client, AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, "www.example.test");
        using (client)
        {
            List<IDisposable> held = await HoldPlacesAsync(harness, s_contoso, CertificationAuthorityCallLimit.MaximumConcurrentCalls - 1);

            Task<AcmeResponse> finalizing = client.FinalizeAsync(order, csr, cancellation);
            await inSubmit.Task.WaitAsync(s_patience, cancellation);
            Task<IDisposable> fifth = Limit(harness).EnterAsync(s_contoso, cancellation);

            Assert.False(fifth.IsCompleted);

            release.SetResult();
            Assert.Equal(HttpStatusCode.OK, (await finalizing.WaitAsync(s_patience, cancellation)).StatusCode);
            (await fifth.WaitAsync(s_patience, cancellation)).Dispose();
            Release(held);
        }
    }

    [Fact]
    public async Task A_finalize_that_finds_no_place_in_ten_seconds_is_told_to_try_again_and_the_Order_stays_ready()
    {
        using AcmeServerHarness harness = Harness(Contoso);
        (AcmeTestClient client, AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, "www.example.test");
        using (client)
        {
            List<IDisposable> held = await HoldEveryPlaceAsync(harness, s_contoso);

            AcmeResponse busy = await AfterTheWaitAsync(harness, client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken));

            Assert.Equal(HttpStatusCode.ServiceUnavailable, busy.StatusCode);
            Assert.Equal("60", busy.Header("Retry-After"));
            Assert.Equal(
                """{"type":"urn:ietf:params:acme:error:serverInternal","detail":"The Certification Authorities that can issue this certificate are busy. An administrator of this ACME Server can see the cause in its Readiness Report and Diagnostic Log. The Order is still ready; send the same finalize request again. Retry after 60 seconds.","status":503}""",
                busy.Body);
            Assert.DoesNotContain("CONTOSO", busy.Body);
            Assert.Empty(harness.CertificationAuthorityClient.Submissions);
            Assert.Equal("ready", await OrderStatusAsync(client, order));

            // The Certification Authority answered everything it was asked: it is not marked
            // unreachable, no Audit Event says so, and the Diagnostic Log names it.
            CertificationAuthorityReachabilityMonitor reachability = harness.Services.GetRequiredService<CertificationAuthorityReachabilityMonitor>();
            Assert.False(reachability.IsKnownUnreachable(Contoso));
            Assert.Empty(harness.AuditSink.Of(AuditEvents.CertificationAuthorityUnreachable));
            LogCaptureEntry warning = Assert.Single(harness.Log.Entries, entry => entry.Message.Contains("each had every call", StringComparison.Ordinal));
            Assert.Equal(LogLevel.Warning, warning.Level);
            Assert.Contains(Contoso, warning.Message);

            // The same finalize, once a place is free.
            Release(held);
            AcmeResponse retried = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

            Assert.Equal(HttpStatusCode.OK, retried.StatusCode);
        }
    }

    [Fact]
    public async Task When_every_Certification_Authority_is_full_the_Diagnostic_Log_names_each_of_them()
    {
        using AcmeServerHarness harness = Harness(Contoso, Fabrikam);
        (AcmeTestClient client, AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, "www.example.test");
        using (client)
        {
            List<IDisposable> held = [
                .. await HoldEveryPlaceAsync(harness, s_contoso),
                .. await HoldEveryPlaceAsync(harness, AcmeServerHarness.ConfigurationStringOf(Fabrikam))];

            AcmeResponse busy = await AfterTheWaitAsync(harness, client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken));

            Assert.Equal(HttpStatusCode.ServiceUnavailable, busy.StatusCode);
            LogCaptureEntry warning = Assert.Single(harness.Log.Entries, entry => entry.Message.Contains("each had every call", StringComparison.Ordinal));
            Assert.True(
                warning.Message.Contains($"Certification Authorities {Contoso}, {Fabrikam} each", StringComparison.Ordinal)
                || warning.Message.Contains($"Certification Authorities {Fabrikam}, {Contoso} each", StringComparison.Ordinal),
                warning.Message);
            Release(held);
        }
    }

    [Fact]
    public async Task A_Certification_Authority_with_no_place_free_is_passed_over_and_the_next_one_issues()
    {
        using AcmeServerHarness harness = Harness(Contoso, Fabrikam);

        // The probe has found Fabrikam unreachable, so that Contoso is tried first, and is full.
        harness.Services.GetRequiredService<CertificationAuthorityReachabilityMonitor>()
            .MarkUnreachable(Fabrikam, harness.Clock.GetUtcNow(), "The RPC server is unavailable.");
        (AcmeTestClient client, AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, "www.example.test");
        using (client)
        {
            int unreachableBefore = harness.AuditSink.Of(AuditEvents.CertificationAuthorityUnreachable).Count;
            List<IDisposable> held = await HoldEveryPlaceAsync(harness, s_contoso);

            AcmeResponse issued = await AfterTheWaitAsync(harness, client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken));

            Assert.Equal(HttpStatusCode.OK, issued.StatusCode);
            Assert.Equal(AcmeServerHarness.ConfigurationStringOf(Fabrikam), Assert.Single(harness.CertificationAuthorityClient.Submissions).ConfigurationString);
            Assert.False(harness.Services.GetRequiredService<CertificationAuthorityReachabilityMonitor>().IsKnownUnreachable(Contoso));
            Assert.Equal(unreachableBefore, harness.AuditSink.Of(AuditEvents.CertificationAuthorityUnreachable).Count);
            Release(held);
        }
    }

    [Fact]
    public async Task A_busy_Certification_Authority_and_one_that_refuses_leave_the_Order_ready_for_the_busy_one()
    {
        // The busy one might have taken it: failing the Order as a denial would be a guess, and
        // the refusal is recorded, so the next finalize does not ask the refusing one again.
        using AcmeServerHarness harness = Harness(Contoso, Fabrikam);
        string fabrikam = AcmeServerHarness.ConfigurationStringOf(Fabrikam);
        harness.Services.GetRequiredService<CertificationAuthorityReachabilityMonitor>()
            .MarkUnreachable(Fabrikam, harness.Clock.GetUtcNow(), "The RPC server is unavailable.");
        harness.CertificationAuthorityClient.SubmitFailures[fabrikam] = new EnrollmentRefusedException("Fabrikam refuses.");
        (AcmeTestClient client, AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, "www.example.test");
        using (client)
        {
            List<IDisposable> held = await HoldEveryPlaceAsync(harness, s_contoso);

            AcmeResponse busy = await AfterTheWaitAsync(harness, client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken));

            Assert.Equal(HttpStatusCode.ServiceUnavailable, busy.StatusCode);
            Assert.Equal("ready", await OrderStatusAsync(client, order));
            Release(held);
        }
    }

    [Fact]
    public async Task A_revocation_that_finds_no_place_in_ten_seconds_is_told_to_try_again_and_nothing_is_revoked()
    {
        using AcmeServerHarness harness = Harness(Contoso);
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await client.ObtainCertificateAsync(harness, key, TestContext.Current.CancellationToken, "www.example.test");
        List<IDisposable> held = await HoldEveryPlaceAsync(harness, s_contoso);
        string payload = $$"""{"certificate":"{{Base64Url.EncodeToString(certificate.RawData)}}"}""";

        AcmeResponse busy = await AfterTheWaitAsync(harness, client.PostAsync(RevokeCertUrl, payload, TestContext.Current.CancellationToken));

        Assert.Equal(HttpStatusCode.ServiceUnavailable, busy.StatusCode);
        Assert.Equal("60", busy.Header("Retry-After"));
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:serverInternal","detail":"The Certification Authority that issued this certificate is busy. The certificate has not been revoked; send the same request again. An administrator of this ACME Server can see the cause in its Readiness Report and Diagnostic Log. Retry after 60 seconds.","status":503}""",
            busy.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);
        Assert.Empty(harness.AuditSink.Of(AuditEvents.CertificationAuthorityRevocationFailed));
        LogCaptureEntry warning = Assert.Single(harness.Log.Entries, entry => entry.Message.Contains("was not attempted", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Warning, warning.Level);
        Assert.StartsWith(
            $"Revoking certificate {certificate.SerialNumber} at Certification Authority {Contoso} was not attempted: ",
            warning.Message,
            StringComparison.Ordinal);

        Release(held);
        AcmeResponse revoked = await client.PostAsync(RevokeCertUrl, payload, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
    }

    [Fact]
    public async Task A_certificate_finalize_rejects_is_revoked_at_once_although_every_place_is_held()
    {
        // ADR 0061: the revocation of a certificate the ACME Server rejected takes no place, since
        // a certificate left valid because the Certification Authority was busy is worse than one
        // call over the limit. The fake clock never moves here, so a revocation that waited for a
        // place would never be answered rather than answered Busy after ten seconds.
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness(Contoso);
        List<IDisposable> held = [];
        Task<IDisposable>? fourth = null;
        harness.CertificationAuthorityClient.AdditionalDnsName = "evil.example.test";

        // The submission holds the fourth place; the test queues for it while the submission is in
        // flight and is handed it the moment the submission gives it back, before the certificate
        // is verified, so every place is held when the revocation is due.
        harness.CertificationAuthorityClient.WhileSubmitting = _ =>
        {
            fourth = Limit(harness).EnterAsync(s_contoso, cancellation);

            return Task.CompletedTask;
        };
        (AcmeTestClient client, AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, "www.example.test");
        using (client)
        {
            try
            {
                held.AddRange(await HoldPlacesAsync(harness, s_contoso, CertificationAuthorityCallLimit.MaximumConcurrentCalls - 1));
                DateTimeOffset before = harness.Clock.GetUtcNow();

                AcmeResponse finalized = await client.FinalizeAsync(order, csr, cancellation).WaitAsync(s_patience, cancellation);

                Assert.NotNull(fourth);
                await fourth.WaitAsync(s_patience, cancellation);
                Assert.Equal(HttpStatusCode.Forbidden, finalized.StatusCode);
                Assert.Equal(before, harness.Clock.GetUtcNow());
                X509Certificate2 issued = Assert.Single(harness.CertificationAuthorityClient.Issued);
                Assert.Equal(
                    [(s_contoso, issued.SerialNumber, RevocationReason.Unspecified)],
                    harness.CertificationAuthorityClient.Revocations);
                Assert.Equal(
                    "Revoked",
                    harness.AuditSink.One(AuditEvents.IssuedCertificateVerificationFailed).Field(AuditFieldNames.RevocationOutcome));
                Assert.Single(harness.AuditSink.Of(AuditEvents.CertificateRevoked));
                Assert.DoesNotContain(harness.Log.Entries, entry => entry.Message.Contains("was not attempted", StringComparison.Ordinal));
            }
            finally
            {
                if (fourth is { IsCompletedSuccessfully: true })
                {
                    held.Add(await fourth);
                }

                Release(held);
            }
        }
    }

    [Fact]
    public async Task A_download_that_finds_no_place_in_ten_seconds_is_told_to_try_again()
    {
        using AcmeServerHarness harness = Harness(Contoso).WithSetting("Logging:LogLevel:Default", "Information");
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        await client.ObtainCertificateAsync(harness, key, TestContext.Current.CancellationToken, "www.example.test");
        string certificateUrl = await client.CertificateUrlAsync(TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromDays(7));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        List<IDisposable> held = await HoldEveryPlaceAsync(harness, s_contoso);

        AcmeResponse busy = await AfterTheWaitAsync(harness, client.PostAsync(certificateUrl, "", TestContext.Current.CancellationToken));

        Assert.Equal(HttpStatusCode.ServiceUnavailable, busy.StatusCode);
        Assert.Equal("60", busy.Header("Retry-After"));
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:serverInternal","detail":"The Certification Authority is busy and the certificate could not be retrieved from it now. The ACME Server no longer holds a copy of its own. An administrator of this ACME Server can see the cause in its Readiness Report and Diagnostic Log. Retry after 60 seconds.","status":503}""",
            busy.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Retrievals);

        // The administrator is told which Certification Authority, once: the line where it was
        // decided, and no second one for the answer.
        LogCaptureEntry warning = Assert.Single(harness.Log.Entries, entry => entry.Message.Contains("was not attempted", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Warning, warning.Level);
        Assert.Contains(Contoso, warning.Message);
        Assert.DoesNotContain(harness.Log.Entries, entry => entry.Message.Contains("was answered 503", StringComparison.Ordinal));

        Release(held);
        Assert.Equal(HttpStatusCode.OK, (await client.PostAsync(certificateUrl, "", TestContext.Current.CancellationToken)).StatusCode);
    }

    [Fact]
    public async Task The_probes_run_while_every_place_is_held()
    {
        // They must still be able to notice a Certification Authority whose every place is held by hung calls.
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness(Contoso);
        List<IDisposable> held = await HoldEveryPlaceAsync(harness, s_contoso);

        BackgroundCycleReport report = await harness.RunDiscoveryCycleAsync(cancellation).WaitAsync(s_patience, cancellation);

        Assert.True(report.Succeeded);
        Assert.Contains(s_contoso, harness.CertificationAuthorityClient.Probes);
        Release(held);
    }
}
