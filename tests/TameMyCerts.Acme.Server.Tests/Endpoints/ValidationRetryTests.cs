using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// A transient failure does not cost a server owner a certificate: a failed attempt is retried on
/// a configurable schedule, and only the last failure is reported.
/// </summary>
public sealed class ValidationRetryTests
{
    private const string DnsName = "www.example.test";

    private static AcmeServerHarness Harness(string? retryDelays = null)
    {
        AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

        return retryDelays is null ? harness : harness.WithList("Acme:Validation:RetryDelays", retryDelays.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
    }

    [Fact]
    public async Task A_Challenge_being_retried_stays_processing_and_carries_no_error_member_because_acme_sh_cannot_parse_a_nested_object()
    {
        // The RFC 8555 erratum permits retries; the client constraint on nested objects forbids an
        // error object mid-flight. The error attaches only on reaching the terminal state.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge challenge = await client.StartHttpChallengeAsync(DnsName, TestContext.Current.CancellationToken);

        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse retried = await client.PostAsync(challenge.Url, "", TestContext.Current.CancellationToken);
        AcmeResponse authorization = await client.PostAsync(challenge.AuthorizationUrl!, "", TestContext.Current.CancellationToken);
        AcmeResponse order = await client.PostAsync(challenge.OrderUrl!, "", TestContext.Current.CancellationToken);

        Assert.Equal(
            $$"""{"type":"http-01","url":"{{challenge.Url}}","status":"processing","token":"{{challenge.Token}}"}""",
            retried.Body);
        Assert.Contains("\"status\":\"pending\",\"expires\"", authorization.Body);
        Assert.StartsWith("""{"status":"pending",""", order.Body);
    }

    [Fact]
    public async Task A_Challenge_being_retried_tells_the_client_when_to_look_again_with_Retry_After_on_it_and_its_Authorization()
    {
        // The other half of RFC 8555 §8.2's retry state, next to the error member withheld above:
        // the header carries no client constraint, and it is the one signal some clients act on.
        // Rounded up, so a client never looks before the attempt is due. The Order says nothing;
        // finalization is inline and lasts one CA round trip.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge challenge = await client.StartHttpChallengeAsync(DnsName, TestContext.Current.CancellationToken);

        AcmeResponse due = await client.PostAsync(challenge.Url, "", TestContext.Current.CancellationToken);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromSeconds(2.5));
        AcmeResponse retried = await client.PostAsync(challenge.Url, "", TestContext.Current.CancellationToken);
        AcmeResponse authorization = await client.PostAsync(challenge.AuthorizationUrl!, "", TestContext.Current.CancellationToken);
        AcmeResponse order = await client.PostAsync(challenge.OrderUrl!, "", TestContext.Current.CancellationToken);

        Assert.Equal("1", due.Header("Retry-After"));
        Assert.Equal("3", retried.Header("Retry-After"));
        Assert.Equal("3", authorization.Header("Retry-After"));
        Assert.Null(order.Header("Retry-After"));
    }

    [Fact]
    public async Task A_Challenge_that_has_been_validated_carries_no_Retry_After()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge challenge = await client.StartHttpChallengeAsync(DnsName, TestContext.Current.CancellationToken);
        client.PublishHttpResponse(harness, DnsName, challenge);

        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse validated = await client.PostAsync(challenge.Url, "", TestContext.Current.CancellationToken);
        AcmeResponse authorization = await client.PostAsync(challenge.AuthorizationUrl!, "", TestContext.Current.CancellationToken);

        Assert.Contains("\"status\":\"valid\",\"token\"", validated.Body);
        Assert.Null(validated.Header("Retry-After"));
        Assert.Null(authorization.Header("Retry-After"));
    }

    [Theory]
    [InlineData(null, "600")]
    [InlineData("00:01:00", "60")]
    public async Task Retry_After_is_capped_because_acme_sh_gives_up_on_one_over_600_seconds(string? maximumRetryAfter, string expected)
    {
        using AcmeServerHarness harness = Harness("00:30:00");
        if (maximumRetryAfter is not null)
        {
            harness.WithSetting("Acme:Validation:MaximumRetryAfter", maximumRetryAfter);
        }

        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge challenge = await client.StartHttpChallengeAsync(DnsName, TestContext.Current.CancellationToken);

        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse retried = await client.PostAsync(challenge.Url, "", TestContext.Current.CancellationToken);
        AcmeResponse authorization = await client.PostAsync(challenge.AuthorizationUrl!, "", TestContext.Current.CancellationToken);

        Assert.Equal(expected, retried.Header("Retry-After"));
        Assert.Equal(expected, authorization.Header("Retry-After"));
    }

    [Fact]
    public async Task A_retry_waits_for_its_delay_and_then_succeeds_if_the_response_has_appeared()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge challenge = await client.StartHttpChallengeAsync(DnsName, TestContext.Current.CancellationToken);

        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        client.PublishHttpResponse(harness, DnsName, challenge);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        int attemptsBeforeTheDelayPassed = harness.OutboundHttpProbe.Requests.Count;
        harness.Clock.Advance(TimeSpan.FromSeconds(5));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse authorization = await client.PostAsync(challenge.AuthorizationUrl!, "", TestContext.Current.CancellationToken);

        Assert.Equal(1, attemptsBeforeTheDelayPassed);
        Assert.Equal(2, harness.OutboundHttpProbe.Requests.Count);
        Assert.Contains("\"status\":\"valid\",\"expires\"", authorization.Body);
    }

    [Fact]
    public async Task The_last_failure_fails_the_Challenge_with_its_error_and_the_Authorization_at_once()
    {
        // Two retries by default, so three attempts over 5 + 15 seconds. The Authorization
        // fails as soon as the attempted Challenge exhausts its retries, and the Order with it:
        // nothing waits for every Challenge to fail.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge challenge = await client.StartHttpChallengeAsync(DnsName, TestContext.Current.CancellationToken);

        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromSeconds(5));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse stillProcessing = await client.PostAsync(challenge.Url, "", TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromSeconds(15));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse failed = await client.PostAsync(challenge.Url, "", TestContext.Current.CancellationToken);
        AcmeResponse authorization = await client.PostAsync(challenge.AuthorizationUrl!, "", TestContext.Current.CancellationToken);
        AcmeResponse order = await client.PostAsync(challenge.OrderUrl!, "", TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromMinutes(5));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        Assert.Contains("\"status\":\"processing\"", stillProcessing.Body);
        Assert.DoesNotContain("error", stillProcessing.Body);
        Assert.Equal(
            $$$"""{"type":"http-01","url":"{{{challenge.Url}}}","status":"invalid","token":"{{{challenge.Token}}}","error":{"type":"urn:ietf:params:acme:error:incorrectResponse","detail":"Fetching http://www.example.test/.well-known/acme-challenge/{{{challenge.Token}}} answered 404 rather than 200."}}""",
            failed.Body);
        Assert.Contains("\"status\":\"invalid\",\"expires\"", authorization.Body);
        Assert.StartsWith("""{"status":"invalid",""", order.Body);
        Assert.Equal(3, harness.OutboundHttpProbe.Requests.Count);
    }

    [Fact]
    public async Task The_retry_schedule_is_configurable_because_internal_networks_converge_more_slowly()
    {
        using AcmeServerHarness harness = Harness("00:05:00");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge challenge = await client.StartHttpChallengeAsync(DnsName, TestContext.Current.CancellationToken);

        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromMinutes(4));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        int attemptsAfterFourMinutes = harness.OutboundHttpProbe.Requests.Count;
        harness.Clock.Advance(TimeSpan.FromMinutes(1));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse failed = await client.PostAsync(challenge.Url, "", TestContext.Current.CancellationToken);

        Assert.Equal(1, attemptsAfterFourMinutes);
        Assert.Equal(2, harness.OutboundHttpProbe.Requests.Count);
        Assert.Contains("\"status\":\"invalid\",\"token\"", failed.Body);
    }

    [Fact]
    public async Task An_empty_schedule_means_the_first_failure_is_final()
    {
        using AcmeServerHarness harness = Harness("");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge challenge = await client.StartHttpChallengeAsync(DnsName, TestContext.Current.CancellationToken);

        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse failed = await client.PostAsync(challenge.Url, "", TestContext.Current.CancellationToken);

        Assert.Contains("\"status\":\"invalid\",\"token\"", failed.Body);
    }

    [Fact]
    public async Task A_wrong_key_authorization_is_reported_as_unauthorized()
    {
        using AcmeServerHarness harness = Harness("");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge challenge = await client.StartHttpChallengeAsync(DnsName, TestContext.Current.CancellationToken);
        harness.OutboundHttpProbe.Responses[AcmeTestClient.WellKnownUrl(DnsName, challenge)] =
            new OutboundHttpResponse(200, challenge.Token + ".somebody-elses-thumbprint");

        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse failed = await client.PostAsync(challenge.Url, "", TestContext.Current.CancellationToken);

        Assert.Contains(
            $$"""
            "error":{"type":"urn:ietf:params:acme:error:unauthorized","detail":"The key authorization at http://www.example.test/.well-known/acme-challenge/{{challenge.Token}} is not the one for this Account and Challenge. Check that the response was published by the client holding this Account's key."}
            """,
            failed.Body);
    }

    [Fact]
    public async Task A_host_that_cannot_be_reached_is_reported_as_a_connection_error()
    {
        using AcmeServerHarness harness = Harness("").WithSetting("Logging:LogLevel:Default", "Information");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge challenge = await client.StartHttpChallengeAsync(DnsName, TestContext.Current.CancellationToken);
        harness.OutboundHttpProbe.Failures[AcmeTestClient.WellKnownUrl(DnsName, challenge)] =
            new HttpRequestException(HttpRequestError.ConnectionError, "No connection could be made to 198.51.100.99.");

        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse failed = await client.PostAsync(challenge.Url, "", TestContext.Current.CancellationToken);

        // The transport's words go to the Diagnostic Log, and the Challenge's error has its own (ADR 0086).
        Assert.Contains(
            $$"""
            "error":{"type":"urn:ietf:params:acme:error:connection","detail":"Fetching http://www.example.test/.well-known/acme-challenge/{{challenge.Token}} failed: the connection failed."}
            """,
            failed.Body);
        Assert.DoesNotContain("198.51.100.99", failed.Body, StringComparison.Ordinal);
        Assert.Contains(
            harness.Log.Entries,
            entry => entry.Message.Contains("did not prove control", StringComparison.Ordinal)
                && entry.Exception is not null
                && entry.Exception.Contains("No connection could be made to 198.51.100.99.", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_host_that_does_not_answer_within_the_timeout_is_reported_as_a_connection_error()
    {
        // The client's timeout surfaces as a cancellation that nobody asked for.
        using AcmeServerHarness harness = Harness("");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge challenge = await client.StartHttpChallengeAsync(DnsName, TestContext.Current.CancellationToken);
        harness.OutboundHttpProbe.Failures[AcmeTestClient.WellKnownUrl(DnsName, challenge)] =
            new TaskCanceledException("The request was canceled due to the configured HttpClient.Timeout of 30 seconds elapsing.");

        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse failed = await client.PostAsync(challenge.Url, "", TestContext.Current.CancellationToken);

        Assert.Contains(
            $$"""
            "error":{"type":"urn:ietf:params:acme:error:connection","detail":"Fetching http://www.example.test/.well-known/acme-challenge/{{challenge.Token}} timed out after 30 seconds."}
            """,
            failed.Body);
    }

    [Fact]
    public async Task A_validator_that_breaks_costs_one_attempt_and_not_the_whole_queue()
    {
        // The cycle reports success — the queue was processed — and the Challenge moves through
        // its schedule like any other failure; a second Challenge behind it is still attempted.
        using AcmeServerHarness harness = Harness("");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge broken = await client.StartHttpChallengeAsync(DnsName, TestContext.Current.CancellationToken);
        AcmeChallenge healthy = await client.StartHttpChallengeAsync("api.example.test", TestContext.Current.CancellationToken);
        harness.OutboundHttpProbe.Failures[AcmeTestClient.WellKnownUrl(DnsName, broken)] = new InvalidOperationException("the probe fell over");
        client.PublishHttpResponse(harness, "api.example.test", healthy);

        BackgroundCycleReport cycle = await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse failed = await client.PostAsync(broken.Url, "", TestContext.Current.CancellationToken);
        AcmeResponse validated = await client.PostAsync(healthy.Url, "", TestContext.Current.CancellationToken);

        Assert.True(cycle.Succeeded);
        Assert.Contains(
            """
            "error":{"type":"urn:ietf:params:acme:error:serverInternal","detail":"The ACME Server failed while attempting this Challenge. Its Diagnostic Log has the details."}
            """,
            failed.Body);
        Assert.Contains("\"status\":\"valid\",\"token\"", validated.Body);
    }

    [Fact]
    public async Task A_settings_file_that_still_names_the_removed_per_cycle_limit_starts_and_the_limit_bounds_nothing()
    {
        // Acme:Validation:MaximumChallengesPerCycle went with the batch it bounded. A key the
        // section does not have is ignored, as every unknown key under it is: the host starts, and
        // both Challenges are attempted in one run.
        using AcmeServerHarness harness = Harness()
            .WithSetting("Acme:Validation:MaximumChallengesPerCycle", "1")
            .WithSetting("Acme:Validation:NoSuchSetting", "1");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await client.StartHttpChallengeAsync(DnsName, TestContext.Current.CancellationToken);
        await client.StartHttpChallengeAsync("api.example.test", TestContext.Current.CancellationToken);

        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        Assert.Equal(2, harness.OutboundHttpProbe.Requests.Count);
    }
}
