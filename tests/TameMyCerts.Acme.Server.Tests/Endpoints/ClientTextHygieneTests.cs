using System.Globalization;
using System.Net;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.Logging;
using TameMyCerts.Acme.Server.Middleware;
using TameMyCerts.Acme.Server.Protocol;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// Text a client controls (a header, a JWS member, a record it published) reaches the Diagnostic
/// Log and the Audit Events with no control, separator, bidi or invisible character left in it.
/// The fakes stand in for the sinks, so each assertion passes what was captured through the code
/// the real sink runs: the Diagnostic Log's formatter, the audit channel's validation.
/// </summary>
public sealed class ClientTextHygieneTests
{
    private const string Hostile = "\u001b[2K\u202eforged\u2028line\u0085\u200b\u0007";

    private static bool IsHidden(char character) =>
        char.GetUnicodeCategory(character) is UnicodeCategory.Control
            or UnicodeCategory.LineSeparator
            or UnicodeCategory.ParagraphSeparator
            or UnicodeCategory.Format;

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer"));

    [Fact]
    public async Task A_hostile_User_Agent_reaches_the_AccountCreated_event_as_visible_escapes()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        Assert.True(client.Http.DefaultRequestHeaders.TryAddWithoutValidation("User-Agent", "curl/8.0 " + Hostile));

        await client.RegisterAsync(TestContext.Current.CancellationToken);

        string written = AuditEventValidation.NormalizeValue(harness.AuditSink.One(AuditEvents.AccountCreated).Field(AuditFieldNames.UserAgent)!);
        Assert.Equal("curl/8.0 \\u001B[2K\\u202Eforged\\u2028line\\u0085\\u200B\\u0007", written);
    }

    [Fact]
    public async Task A_hostile_JWS_algorithm_before_authentication_reaches_the_Information_line_as_visible_escapes()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Logging:LogLevel:Default", "Information");
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.Algorithm = "\u001b[2K");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        LogCaptureEntry refused = Assert.Single(harness.Log.Entries, entry => entry.Category == typeof(AcmeResults).FullName && entry.Level is LogLevel.Information);
        string line = DiagnosticLogFormatter.Indent(refused.Message);
        Assert.Contains("JWS signature algorithm '\\u001B[2K' is not supported.", line, StringComparison.Ordinal);
        Assert.DoesNotContain(line, IsHidden);
    }

    [Fact]
    public async Task A_hostile_request_header_reaches_the_protocol_trace_line_as_visible_escapes()
    {
        using AcmeServerHarness harness = Harness()
            .WithSetting("Logging:LogLevel:Default", "Warning")
            .WithSetting("Logging:LogLevel:" + ProtocolTraceMiddleware.Category, "Debug");
        using HttpClient http = harness.CreateClient();
        Assert.True(http.DefaultRequestHeaders.TryAddWithoutValidation("User-Agent", "curl/8.0 " + Hostile));

        using HttpResponseMessage response = await http.GetAsync("/acme/directory", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        LogCaptureEntry request = harness.Log.Entries.First(entry => entry.Category == ProtocolTraceMiddleware.Category);
        string line = DiagnosticLogFormatter.Indent(request.Message).Replace(Environment.NewLine, string.Empty, StringComparison.Ordinal);
        Assert.Contains("\\u001B[2K\\u202Eforged", line, StringComparison.Ordinal);
        Assert.DoesNotContain(line, IsHidden);
    }

    [Fact]
    public async Task A_hostile_dns_persist_01_record_is_echoed_bounded_into_the_Challenge_error_and_the_AuthorizationFailed_event()
    {
        using AcmeServerHarness harness = Harness()
            .WithList("Acme:Validation:OfferedChallengeTypes", "dns-01", "dns-persist-01")
            .WithList("Acme:Validation:RetryDelays");
        var nameServer = IPAddress.Parse("192.0.2.53");
        harness.DnsResolver.WithZone("example.test", "ns1.example.test", nameServer);
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        string parameter = Hostile + new string('a', 2000);
        harness.DnsResolver.Publish(
            nameServer,
            new DnsRecord("_validation-persist.www.example.test", DnsRecordType.Txt, "acme.example.test; accounturi=abc; " + parameter));
        AcmeResponse order = await client.NewOrderAsync("""{"identifiers":[{"type":"dns","value":"www.example.test"}]}""", TestContext.Current.CancellationToken);
        AcmeResponse authorization = await client.PostAsync(RawJson.Strings(order.Body, "authorizations").Single(), "", TestContext.Current.CancellationToken);
        string challengeUrl = ChallengeUrl(authorization.Body, "dns-persist-01");

        await client.PostAsync(challengeUrl, "{}", TestContext.Current.CancellationToken);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse failed = await client.PostAsync(challengeUrl, "", TestContext.Current.CancellationToken);

        string echo = $"'{parameter[..64]}...' is not a tag=value parameter.";
        string detail = ErrorDetail(failed.Body);
        Assert.EndsWith(echo, detail, StringComparison.Ordinal);
        Assert.True(detail.Length <= 64 + 256, $"The Challenge error quotes {detail.Length} characters.");
        string audited = AuditEventValidation.NormalizeValue(harness.AuditSink.One(AuditEvents.AuthorizationFailed).Field(AuditFieldNames.ErrorDetail)!);
        Assert.Contains("'\\u001B[2K\\u202Eforged\\u2028line\\u0085\\u200B\\u0007aaa", audited, StringComparison.Ordinal);
        Assert.DoesNotContain(audited, IsHidden);
    }

    private static string ChallengeUrl(string authorizationBody, string type)
    {
        using var document = JsonDocument.Parse(authorizationBody);

        return document.RootElement.GetProperty("challenges").EnumerateArray()
            .Single(element => element.GetProperty("type").GetString() == type)
            .GetProperty("url").GetString()!;
    }

    private static string ErrorDetail(string challengeBody)
    {
        using var document = JsonDocument.Parse(challengeBody);

        return document.RootElement.GetProperty("error").GetProperty("detail").GetString()!;
    }
}
