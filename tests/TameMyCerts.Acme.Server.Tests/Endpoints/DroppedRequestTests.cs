using System.Net;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Server.Middleware;
using TameMyCerts.Acme.Server.Protocol;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// A request whose client dropped the connection or cut its body short is the client's doing, not
/// a failure of the ACME Server, whichever exception the server raises for it: no Error line and no
/// stack trace, one Information line with the caller's address and the correlation identifier, no
/// problem document, and no permit spent from the verification failure limit, because a dropped
/// connection is not a forged request.
/// </summary>
public sealed partial class DroppedRequestTests
{
    private const string Caller = "203.0.113.10";

    /// <summary>At Information, where the line is written; the shipped default, Warning, holds none of it.</summary>
    private static AcmeServerHarness Harness(string level = "Information") =>
        new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer"))
            .WithSetting("Logging:LogLevel:Default", level)
            .WithSetting("Acme:RateLimiting:VerificationFailure:PermitLimit", "1");

    [Fact]
    public async Task The_shipped_log_level_holds_nothing_of_a_dropped_request()
    {
        using AcmeServerHarness harness = Harness("Warning");
        using AcmeTestClient client = new(harness);
        harness.PostBodyFailure = new ConnectionResetException("The client has disconnected");

        AcmeResponse response = await client.PostAsync(AcmeTestClient.NewAccountUrl, "{}", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.DoesNotContain(harness.Log.Entries, entry => entry.Category == typeof(UnhandledFailureMiddleware).FullName);
    }

    public static TheoryData<string> BodyFailures => ["reset", "io", "bad request"];

    private static IOException BodyFailure(string kind) => kind switch
    {
        "reset" => new ConnectionResetException("The client has disconnected"),
        "io" => new IOException("The connection failed."),
        _ => new BadHttpRequestException("Unexpected end of request content.", StatusCodes.Status400BadRequest),
    };

    /// <summary>Proves the window is whole: the first forged request is refused as such, the second for the limit.</summary>
    private static async Task AssertNoVerificationFailureWasCountedAsync(AcmeServerHarness harness, AcmeTestClient client)
    {
        harness.PostBodyFailure = null;
        harness.PostsAborted = false;

        AcmeResponse first = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.Url = AcmeServerHarness.BaseUrl + "/acme/new-order");
        AcmeResponse second = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.Url = AcmeServerHarness.BaseUrl + "/acme/new-order");

        Assert.Equal(HttpStatusCode.Forbidden, first.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, second.StatusCode);
    }

    private static LogCaptureEntry AssertOneInformationLineAndNoError(AcmeServerHarness harness)
    {
        Assert.DoesNotContain(harness.Log.Entries, entry => entry.Level >= LogLevel.Error);

        LogCaptureEntry logged = Assert.Single(
            harness.Log.Entries,
            entry => entry.Category == typeof(UnhandledFailureMiddleware).FullName);
        Assert.Equal(LogLevel.Information, logged.Level);
        Assert.Null(logged.Exception);
        Assert.Contains(Caller, logged.Message, StringComparison.Ordinal);
        Assert.Single(logged.Scopes, scope => CorrelationScope().IsMatch(scope));

        // Nor is it answered with a problem document, which would write a line of its own.
        Assert.DoesNotContain(harness.Log.Entries, entry => entry.Category == typeof(AcmeResults).FullName);

        return logged;
    }

    [Theory]
    [MemberData(nameof(BodyFailures))]
    public async Task A_body_cut_short_is_a_bare_400_and_an_Information_line_and_spends_no_limit(string kind)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        Exception failure = BodyFailure(kind);
        harness.PostBodyFailure = failure;

        AcmeResponse response = await client.PostAsync(AcmeTestClient.NewAccountUrl, "{}", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Null(response.ContentType);
        Assert.Equal(string.Empty, response.Body);
        LogCaptureEntry logged = AssertOneInformationLineAndNoError(harness);
        Assert.Contains(failure.GetType().Name, logged.Message, StringComparison.Ordinal);
        await AssertNoVerificationFailureWasCountedAsync(harness, client);
    }

    [Fact]
    public async Task A_request_whose_client_went_away_is_not_answered_and_spends_no_limit()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        harness.PostsAborted = true;

        AcmeResponse response = await client.PostAsync(AcmeTestClient.NewAccountUrl, "{}", TestContext.Current.CancellationToken);

        Assert.Null(response.ContentType);
        Assert.Equal(string.Empty, response.Body);
        AssertOneInformationLineAndNoError(harness);
        await AssertNoVerificationFailureWasCountedAsync(harness, client);
    }

    [GeneratedRegex("^CorrelationId=[0-9A-Za-z:]{8,}$")]
    private static partial Regex CorrelationScope();
}
