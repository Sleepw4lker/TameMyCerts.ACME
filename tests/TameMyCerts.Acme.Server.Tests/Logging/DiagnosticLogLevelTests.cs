using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Server.Protocol;
using TameMyCerts.Acme.Server.Tests.Endpoints;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Logging;

/// <summary>
/// What each level of the Diagnostic Log is for: Warning is the administrative events only (the
/// conditions an administrator acts on and the requests a Certification Authority denied),
/// Information adds what clients trigger and the progress of every transaction, and Debug adds the
/// housekeeping, the per-request detail and the SQL statements (<c>docs/operations/diagnostic-log.md</c>).
/// The shipped default is Warning.
/// </summary>
public sealed class DiagnosticLogLevelTests
{
    private const string DnsName = "www.example.test";
    private const string RevokeCertUrl = AcmeServerHarness.BaseUrl + "/acme/revoke-cert";
    private const string SettingsFile = "src/TameMyCerts.Acme.Server/appsettings.json";

    private static readonly string s_problemCategory = typeof(AcmeResults).FullName!;

    private static AcmeServerHarness Harness(string level, string retryDelays = "00:00:10")
    {
        AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer"))
            .WithSetting("Logging:LogLevel:Default", level)
            .WithList("Acme:Validation:RetryDelays", retryDelays.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));

        // A Certification Authority that says which templates it has loaded, as a real one does: the fake
        // otherwise has the probe warn that it could not read them, which is not what these tests are about.
        harness.CertificationAuthorityClient.LoadedTemplates[AcmeServerHarness.ConfigurationStringOf("CONTOSO-ISSUING-CA")] = ["AcmeWebServer"];

        return harness;
    }

    private static IReadOnlyList<LogCaptureEntry> ProblemLines(AcmeServerHarness harness) =>
        [.. harness.Log.Entries.Where(entry => entry.Category == s_problemCategory)];

    private static LogCaptureEntry One(AcmeServerHarness harness, LogLevel level, string message)
    {
        LogCaptureEntry entry = Assert.Single(harness.Log.Entries, candidate => candidate.Message == message);
        Assert.Equal(level, entry.Level);

        return entry;
    }

    [Fact]
    public void The_shipped_settings_hold_Default_at_Warning_and_name_no_trace_category()
    {
        JsonObject levels = JsonNode.Parse(File.ReadAllText(Path.Combine(WorkingTree.Root, SettingsFile)))!["Logging"]!["LogLevel"]!.AsObject();

        Assert.Equal(
            [("Default", "Warning"), ("Microsoft", "Warning"), ("Microsoft.AspNetCore", "Warning"), ("System", "Warning")],
            levels.Select(level => (level.Key, (string)level.Value!)));
    }

    [Fact]
    public async Task A_request_answered_with_a_problem_document_writes_one_Information_line_with_the_correlation_id_the_type_the_Account_and_the_Order()
    {
        using AcmeServerHarness harness = Harness("Information");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse missing = await client.PostAsync(
            AcmeServerHarness.BaseUrl + "/acme/order/no-such-order",
            "",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
        LogCaptureEntry line = Assert.Single(ProblemLines(harness));
        Assert.Equal(s_problemCategory, line.Category);
        Assert.Equal(LogLevel.Information, line.Level);
        Assert.Equal(
            $"POST /acme/order/no-such-order was answered 404 https://docs.tamemycerts.com/acme-server/problems/resourceNotFound: There is no Order at " +
            $"'{AcmeServerHarness.BaseUrl}/acme/order/no-such-order'. (Account {client.AccountId}, Order no-such-order)",
            line.Message);
        Assert.Single(line.Scopes, scope => System.Text.RegularExpressions.Regex.IsMatch(scope, "^CorrelationId=[0-9A-Za-z:]{8,}$"));
    }

    [Fact]
    public async Task A_problem_for_a_request_that_named_no_Account_or_Order_says_so()
    {
        using AcmeServerHarness harness = Harness("Information");
        using AcmeTestClient client = new(harness);

        AcmeResponse missing = await client.GetAsync(AcmeServerHarness.BaseUrl + "/acme/nothing-here", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
        Assert.EndsWith("(Account unknown, Order unknown)", Assert.Single(ProblemLines(harness)).Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_problem_document_is_not_written_at_Warning()
    {
        using AcmeServerHarness harness = Harness("Warning");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse missing = await client.PostAsync(
            AcmeServerHarness.BaseUrl + "/acme/order/no-such-order",
            "",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
        Assert.Empty(harness.Log.Entries);
    }

    [Fact]
    public async Task A_badNonce_is_Information_without_the_nonce_and_nothing_at_Warning()
    {
        foreach (string level in (string[])["Warning", "Information"])
        {
            using AcmeServerHarness harness = Harness(level);
            using AcmeTestClient client = new(harness);
            await client.RegisterAsync(TestContext.Current.CancellationToken);
            string stale = await client.NewNonceAsync(TestContext.Current.CancellationToken);

            AcmeResponse refused = await client.PostAsync(
                client.AccountUrl!,
                "",
                TestContext.Current.CancellationToken,
                request => request.Nonce = "Replayed-" + stale);

            Assert.Contains("badNonce", refused.Body, StringComparison.Ordinal);

            if (level is "Warning")
            {
                Assert.Empty(harness.Log.Entries);

                continue;
            }

            LogCaptureEntry line = Assert.Single(harness.Log.Entries, entry => entry.Category == s_problemCategory);
            Assert.Equal(LogLevel.Information, line.Level);
            Assert.Equal(
                $"POST /acme/account/{client.AccountId} was answered 400 urn:ietf:params:acme:error:badNonce; the client retries with a fresh nonce (Account unknown)",
                line.Message);
            Assert.All(harness.Log.Entries, entry => Assert.DoesNotContain("Replayed-" + stale, entry.Rendered, StringComparison.Ordinal));
        }
    }

    [Fact]
    public async Task A_finalize_sent_too_early_is_Information_and_nothing_at_Warning()
    {
        foreach (string level in (string[])["Warning", "Information"])
        {
            using AcmeServerHarness harness = Harness(level);
            using AcmeTestClient client = new(harness);
            using ECDsa key = CertificateSigningRequests.NewKey();
            await client.RegisterAsync(TestContext.Current.CancellationToken);
            AcmeChallenge challenge = await client.StartHttpChallengeAsync(DnsName, TestContext.Current.CancellationToken);
            AcmeResponse order = await client.PostAsync(challenge.OrderUrl!, "", TestContext.Current.CancellationToken);

            AcmeResponse early = await client.FinalizeAsync(
                order,
                CertificateSigningRequests.WithoutSubject(key, DnsName),
                TestContext.Current.CancellationToken);

            Assert.Contains("orderNotReady", early.Body, StringComparison.Ordinal);

            if (level is "Warning")
            {
                Assert.Empty(harness.Log.Entries);

                continue;
            }

            LogCaptureEntry line = Assert.Single(harness.Log.Entries, entry => entry.Category == s_problemCategory);
            Assert.Equal(LogLevel.Information, line.Level);
            Assert.Contains("403 urn:ietf:params:acme:error:orderNotReady", line.Message, StringComparison.Ordinal);
            string orderUrl = challenge.OrderUrl!;
            Assert.EndsWith($"Order {orderUrl[(orderUrl.LastIndexOf('/') + 1)..]})", line.Message, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task A_refusal_by_a_rate_limit_is_one_Information_line_the_limits_own_and_nothing_at_Warning()
    {
        foreach (string level in (string[])["Warning", "Information"])
        {
            using AcmeServerHarness harness = Harness(level).WithSetting("Acme:RateLimiting:Nonce:PermitLimit", "1");
            using AcmeTestClient client = new(harness);

            AcmeResponse granted = await client.GetAsync(AcmeTestClient.NewNonceUrl, TestContext.Current.CancellationToken);
            AcmeResponse refused = await client.GetAsync(AcmeTestClient.NewNonceUrl, TestContext.Current.CancellationToken);

            Assert.Equal(HttpStatusCode.NoContent, granted.StatusCode);
            Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);

            if (level is "Warning")
            {
                Assert.Empty(harness.Log.Entries);

                continue;
            }

            LogCaptureEntry line = Assert.Single(harness.Log.Entries, entry => entry.Message.Contains("rate limit refused", StringComparison.Ordinal));
            Assert.Equal(LogLevel.Information, line.Level);
            Assert.Equal("The Nonce rate limit refused a request: this address has spent its window on this node.", line.Message);
            Assert.Empty(ProblemLines(harness));
        }
    }

    [Fact]
    public async Task A_denial_by_the_Certification_Authority_is_one_line_the_finalization_own()
    {
        using AcmeServerHarness harness = Harness("Warning");
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        harness.CertificationAuthorityClient.NextResult = CertificateSubmissionResult.Denied(4712, "Denied by policy module.", lastStatus: 0);

        AcmeResponse denied = await client.FinalizeAsync(
            order,
            CertificateSigningRequests.WithoutSubject(key, DnsName),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);
        LogCaptureEntry line = Assert.Single(harness.Log.Entries);
        Assert.Equal(LogLevel.Warning, line.Level);
        Assert.Contains("denied request 4712", line.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_Published_Template_that_is_not_served_is_a_Warning_because_an_administrator_has_to_act_on_it()
    {
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer") { EnrollPermitted = false })
            .WithSetting("Logging:LogLevel:Default", "Warning");

        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        LogCaptureEntry line = Assert.Single(harness.Log.Entries, entry => entry.Message.Contains("which is not served", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Warning, line.Level);
    }

    [Fact]
    public async Task Every_step_of_a_transaction_is_an_Information_line_naming_the_Account_the_Order_the_Identifiers_and_the_serial_number()
    {
        using AcmeServerHarness harness = Harness("Information");
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        using var rolledKey = AcmeSigningKey.Es256();
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;

        X509Certificate2 certificate = await client.ObtainCertificateAsync(harness, key, cancellationToken, DnsName);
        string account = client.AccountId;
        string order = RawJson.Strings((await client.PostAsync(client.AccountUrl + "/orders", "", cancellationToken)).Body, "orders")
            .Single()
            .Split('/')[^1];
        string challenge = Assert.Single(
            harness.Log.Entries,
            entry => entry.Message.StartsWith("Challenge ", StringComparison.Ordinal) && entry.Message.Contains("proved control", StringComparison.Ordinal))
            .Message.Split(' ')[1];
        await client.PostAsync(
            RevokeCertUrl,
            $$"""{"certificate":"{{Base64Url.EncodeToString(certificate.RawData)}}","reason":1}""",
            cancellationToken);
        await client.RollKeyAsync(rolledKey, cancellationToken);
        using AcmeTestClient rolled = client.WithKey(harness, rolledKey);
        await rolled.PostAsync(rolled.AccountUrl!, """{"status":"deactivated"}""", cancellationToken);

        One(harness, LogLevel.Information, $"Account {account} was created.");
        One(harness, LogLevel.Information, $"Order {order} was placed by Account {account} for {DnsName}.");
        One(
            harness,
            LogLevel.Information,
            $"Challenge {challenge} (http-01) proved control of {DnsName} for Account {account}; its Authorization is valid.");
        One(
            harness,
            LogLevel.Information,
            $"Order {order} of Account {account} for {DnsName} is ready: every Authorization is valid, and it can be finalized.");
        LogCaptureEntry issued = Assert.Single(harness.Log.Entries, entry => entry.Message.StartsWith("Issued certificate ", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Information, issued.Level);
        Assert.EndsWith($"for Order {order} of Account {account}, covering {DnsName}.", issued.Message, StringComparison.Ordinal);
        LogCaptureEntry revoked = Assert.Single(harness.Log.Entries, entry => entry.Message.StartsWith("Revoked certificate ", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Information, revoked.Level);
        Assert.Contains($"for Account {account}", revoked.Message, StringComparison.Ordinal);
        One(harness, LogLevel.Information, $"Account {account} changed its key; the thumbprint is now {rolledKey.Thumbprint}.");
        One(harness, LogLevel.Information, $"Account {account} was deactivated, with its 0 pending Authorizations.");
    }

    [Fact]
    public async Task An_Authorization_that_failed_for_good_is_an_Information_line_with_the_reason()
    {
        using AcmeServerHarness harness = Harness("Information", retryDelays: "");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge challenge = await client.StartHttpChallengeAsync(DnsName, TestContext.Current.CancellationToken);

        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        LogCaptureEntry line = Assert.Single(harness.Log.Entries, entry => entry.Message.Contains("did not prove control", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Information, line.Level);
        Assert.StartsWith(
            $"Challenge {challenge.Url[(challenge.Url.LastIndexOf('/') + 1)..]} (http-01) did not prove control of {DnsName} for Account {client.AccountId}; its Authorization is invalid. urn:ietf:params:acme:error:incorrectResponse: ",
            line.Message,
            StringComparison.Ordinal);
    }

    [Fact]
    public async Task Progress_is_not_written_at_Warning()
    {
        using AcmeServerHarness harness = Harness("Warning");
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();

        X509Certificate2 certificate = await client.ObtainCertificateAsync(harness, key, TestContext.Current.CancellationToken, DnsName);
        await client.PostAsync(
            RevokeCertUrl,
            $$"""{"certificate":"{{Base64Url.EncodeToString(certificate.RawData)}}"}""",
            TestContext.Current.CancellationToken);

        Assert.Empty(harness.Log.Entries);
    }

    [Theory]
    [InlineData("Warning", false)]
    [InlineData("Information", false)]
    [InlineData("Debug", true)]
    public async Task Housekeeping_is_written_at_Debug_and_not_above(string level, bool written)
    {
        using AcmeServerHarness harness = Harness(level);
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        await client.ObtainCertificateAsync(harness, key, TestContext.Current.CancellationToken, DnsName);

        // Long enough for the Order to expire, its cached chain to be discarded and everything it
        // held to be swept; the cycle refreshes discovery as well.
        harness.Clock.Advance(TimeSpan.FromDays(30));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        string[] housekeeping =
        [
            "Discovered 1 Certification Authorities publishing 1 Certificate Templates.",
            "Retention swept",
            "Discarded 1 cached certificate chains",
            "The Enroll permission on Certificate Templates is checked as",
        ];

        foreach (string expected in housekeeping)
        {
            IEnumerable<LogCaptureEntry> lines = harness.Log.Entries.Where(entry => entry.Message.StartsWith(expected, StringComparison.Ordinal));

            if (written)
            {
                Assert.All(lines, entry => Assert.Equal(LogLevel.Debug, entry.Level));
                Assert.NotEmpty(lines);
            }
            else
            {
                Assert.Empty(lines);
            }
        }
    }

    [Fact]
    public async Task With_the_Debug_block_from_the_documentation_the_SQL_statements_are_logged_without_parameter_values()
    {
        using AcmeServerHarness harness = Harness("Debug")
            .WithSetting("Logging:LogLevel:Microsoft", "Warning")
            .WithSetting("Logging:LogLevel:TameMyCerts.Acme.ProtocolTrace", "Debug")
            .WithSetting("Logging:LogLevel:Microsoft.EntityFrameworkCore.Database.Command", "Information");
        using AcmeTestClient client = new(harness);

        await client.RegisterAsync(
            TestContext.Current.CancellationToken,
            """{"termsOfServiceAgreed":true,"contact":["mailto:secret-contact@example.test"]}""");

        IReadOnlyList<LogCaptureEntry> commands =
            [.. harness.Log.Entries.Where(entry => entry.Category == "Microsoft.EntityFrameworkCore.Database.Command")];
        Assert.Contains(commands, command => command.Message.Contains("INSERT INTO", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(commands, command => command.Message.Contains("'?'", StringComparison.Ordinal));
        Assert.All(commands, command => Assert.DoesNotContain("secret-contact", command.Rendered, StringComparison.Ordinal));
        Assert.All(commands, command => Assert.DoesNotContain(client.Key.Thumbprint, command.Rendered, StringComparison.Ordinal));
    }
}
