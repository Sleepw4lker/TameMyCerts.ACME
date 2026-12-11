using System.Buffers.Text;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Server.Capacity;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// Degradation is read-mostly, not total (ADR 0021): the database is measured against its limit
/// every cycle and reported as a percentage, a warning is raised past 80%, and at the limit
/// Order and Account creation are refused with a proper ACME error while revocation, certificate
/// retrieval and renewal information keep working. An administrator with a full database can
/// still revoke. The measurement is a port, faked here; the limit is the Express edition's ten
/// gigabytes unless configured.
/// </summary>
public sealed class DatabaseCapacityTests
{
    private const string DnsName = "www.example.test";
    private const string RevokeCertUrl = AcmeServerHarness.BaseUrl + "/acme/revoke-cert";
    private const string RenewalInformationUrl = AcmeServerHarness.BaseUrl + "/acme/renewal-info/";
    private const string NewOrderPayload = """{"identifiers":[{"type":"dns","value":"www.example.test"}]}""";
    private const long DefaultLimit = DatabaseCapacityOptions.DefaultSizeLimitBytes;

    /// <summary>A harness with a limit small enough to reason about, or with none set, which is 90% of the Express edition's cap.</summary>
    private static AcmeServerHarness Harness(long? limitBytes = 1000)
    {
        AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer"));

        return limitBytes is long limit
            ? harness.WithSetting("Acme:Database:SizeLimitBytes", limit.ToString(CultureInfo.InvariantCulture))
            : harness;
    }

    /// <summary>The measurement as the readiness report publishes it, which is where an administrator reads it.</summary>
    private static async Task<string> ReportedCapacityAsync(AcmeServerHarness harness, CancellationToken cancellationToken)
    {
        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, cancellationToken);

        return RawJson.Raw(ready.Body, "database");
    }

    /// <summary>Puts the database at a size and lets the cycle measure it.</summary>
    private static async Task MeasureAsync(AcmeServerHarness harness, long usedBytes, CancellationToken cancellationToken)
    {
        harness.DatabaseSize.UsedBytes = usedBytes;
        await harness.RunBackgroundCycleAsync(cancellationToken);
    }

    [Fact]
    public async Task The_database_is_measured_every_cycle_and_reported_as_a_percentage_of_the_limit()
    {
        using AcmeServerHarness harness = Harness();

        string beforeAnyCycle = await ReportedCapacityAsync(harness, TestContext.Current.CancellationToken);
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);
        string afterOne = await ReportedCapacityAsync(harness, TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromSeconds(30));
        await MeasureAsync(harness, usedBytes: 500, TestContext.Current.CancellationToken);
        string afterTwo = await ReportedCapacityAsync(harness, TestContext.Current.CancellationToken);

        Assert.Equal(
            """{"status":"degraded","detail":"The database has not been measured yet; the first background cycle measures it."}""",
            beforeAnyCycle);
        Assert.Equal(
            """{"status":"healthy","level":"normal","usedBytes":250,"limitBytes":1000,"percentage":25,"measuredAt":"2026-03-01T12:00:00Z"}""",
            afterOne);
        Assert.Equal(
            """{"status":"healthy","level":"normal","usedBytes":500,"limitBytes":1000,"percentage":50,"measuredAt":"2026-03-01T12:00:30Z"}""",
            afterTwo);
    }

    [Fact]
    public async Task Past_eighty_percent_the_level_is_a_warning_and_everything_still_works()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        await MeasureAsync(harness, usedBytes: 799, TestContext.Current.CancellationToken);
        string justUnder = await ReportedCapacityAsync(harness, TestContext.Current.CancellationToken);
        await MeasureAsync(harness, usedBytes: 800, TestContext.Current.CancellationToken);
        string at = await ReportedCapacityAsync(harness, TestContext.Current.CancellationToken);
        AcmeResponse registered = await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.NewOrderAsync(NewOrderPayload, TestContext.Current.CancellationToken);

        Assert.Contains(""""level":"normal"""", justUnder);
        Assert.Contains(""""status":"degraded","level":"warning"""", at);
        Assert.Equal(HttpStatusCode.Created, registered.StatusCode);
        Assert.Equal(HttpStatusCode.Created, order.StatusCode);
    }

    [Fact]
    public async Task At_the_limit_Order_and_Account_creation_are_refused_while_revocation_retrieval_and_renewal_information_keep_working()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await client.ObtainCertificateAsync(harness, key, TestContext.Current.CancellationToken, DnsName);
        string certificateUrl = await client.CertificateUrlAsync(TestContext.Current.CancellationToken);
        using AcmeTestClient newcomer = new(harness);

        await MeasureAsync(harness, usedBytes: 1000, TestContext.Current.CancellationToken);
        AcmeResponse orderRefused = await client.NewOrderAsync(NewOrderPayload, TestContext.Current.CancellationToken);
        AcmeResponse accountRefused = await newcomer.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse existingAccount = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            """{"termsOfServiceAgreed":true}""",
            TestContext.Current.CancellationToken,
            request => { request.Kid = null; request.JwkJson = client.Key.Jwk; });
        AcmeResponse accountRead = await client.PostAsync(client.AccountUrl!, "", TestContext.Current.CancellationToken);
        AcmeResponse retrieved = await client.PostAsync(certificateUrl, "", TestContext.Current.CancellationToken);
        AcmeResponse advised = await client.GetAsync(RenewalInformationUrl + AcmeTestClient.CertificateIdOf(certificate), TestContext.Current.CancellationToken);
        AcmeResponse revoked = await client.PostAsync(
            RevokeCertUrl,
            $$"""{"certificate":"{{Base64Url.EncodeToString(certificate.RawData)}}","reason":1}""",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, orderRefused.StatusCode);
        Assert.Equal("application/problem+json", orderRefused.ContentType);
        Assert.Null(orderRefused.Header("Retry-After"));
        Assert.NotNull(orderRefused.ReplayNonce);
        Assert.Equal(
            """{"type":"https://docs.tamemycerts.com/acme-server/problems/databaseFull","detail":"The ACME Server's database has reached its size limit, so placing an Order is refused until the retention sweep or an administrator frees space. Revocation, certificate retrieval and renewal information still work.","status":503}""",
            orderRefused.Body);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, accountRefused.StatusCode);
        Assert.Equal(
            """{"type":"https://docs.tamemycerts.com/acme-server/problems/databaseFull","detail":"The ACME Server's database has reached its size limit, so creating an Account is refused until the retention sweep or an administrator frees space. Revocation, certificate retrieval and renewal information still work.","status":503}""",
            accountRefused.Body);
        Assert.Null(accountRefused.Location);
        Assert.Equal(HttpStatusCode.OK, existingAccount.StatusCode);
        Assert.Equal(HttpStatusCode.OK, accountRead.StatusCode);
        Assert.Equal(HttpStatusCode.OK, retrieved.StatusCode);
        Assert.Equal(HttpStatusCode.OK, advised.StatusCode);
        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
        Assert.Single(harness.CertificationAuthorityClient.Revocations);
        Assert.Contains(
            """"status":"degraded","level":"full"""",
            await ReportedCapacityAsync(harness, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task At_the_limit_an_Account_can_still_roll_its_key_over()
    {
        // A rollover is how an Account holder answers a compromised key, so the size limit does
        // not refuse it; the keyChange limit bounds what it writes (ADR 0049).
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        using var newKey = AcmeSigningKey.Es256();

        await MeasureAsync(harness, usedBytes: 1000, TestContext.Current.CancellationToken);
        AcmeResponse rolled = await client.RollKeyAsync(newKey, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, rolled.StatusCode);
        Assert.Contains(
            """"status":"degraded","level":"full"""",
            await ReportedCapacityAsync(harness, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Room_made_by_an_administrator_is_noticed_at_the_next_cycle_and_creation_resumes()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await MeasureAsync(harness, usedBytes: 1000, TestContext.Current.CancellationToken);
        AcmeResponse refused = await client.NewOrderAsync(NewOrderPayload, TestContext.Current.CancellationToken);

        harness.DatabaseSize.UsedBytes = 100;
        AcmeResponse stillRefused = await client.NewOrderAsync(NewOrderPayload, TestContext.Current.CancellationToken);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse placed = await client.NewOrderAsync(NewOrderPayload, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, refused.StatusCode);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, stillRefused.StatusCode);
        Assert.Equal(HttpStatusCode.Created, placed.StatusCode);
        Assert.Contains(
            """"level":"normal"""",
            await ReportedCapacityAsync(harness, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Each_change_of_level_is_one_line_in_the_Diagnostic_Log_at_the_level_it_calls_for()
    {
        // Nearing and reaching the limit are conditions an administrator acts on, so they are
        // written at the shipped default level (docs/operations/diagnostic-log.md); going back below
        // the threshold is progress, at Information. So is falling from the limit to the threshold,
        // which is not the database passing the threshold again.
        using AcmeServerHarness harness = Harness().WithSetting("Logging:LogLevel:Default", "Information");

        await MeasureAsync(harness, usedBytes: 850, TestContext.Current.CancellationToken);
        await MeasureAsync(harness, usedBytes: 1000, TestContext.Current.CancellationToken);
        await MeasureAsync(harness, usedBytes: 900, TestContext.Current.CancellationToken);
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);

        (LogLevel, string)[] lines =
        [
            .. harness.Log.Entries
                .Where(entry => entry.Category == typeof(DatabaseCapacityMonitor).FullName)
                .Select(entry => (entry.Level, entry.Message[..entry.Message.IndexOf(':', StringComparison.Ordinal)])),
        ];
        Assert.Equal(
            [
                (LogLevel.Warning, "The database is at 85.0% of its size limit"),
                (LogLevel.Error, "The database has reached its size limit"),
                (LogLevel.Information, "The database is back below its size limit and still past the warning threshold"),
                (LogLevel.Information, "The database is back below the warning threshold"),
            ],
            lines);
    }

    [Fact]
    public async Task The_limit_is_ninety_percent_of_the_Express_editions_cap_unless_configured()
    {
        using AcmeServerHarness harness = Harness(limitBytes: null);

        await MeasureAsync(harness, usedBytes: DefaultLimit - 1, TestContext.Current.CancellationToken);
        string justUnder = await ReportedCapacityAsync(harness, TestContext.Current.CancellationToken);
        await MeasureAsync(harness, usedBytes: DefaultLimit, TestContext.Current.CancellationToken);
        string at = await ReportedCapacityAsync(harness, TestContext.Current.CancellationToken);

        Assert.Contains($"\"limitBytes\":{DefaultLimit}", justUnder);
        Assert.Contains(""""level":"warning"""", justUnder);
        Assert.Contains(""""level":"full","usedBytes":9663676416,"limitBytes":9663676416,"percentage":100"""", at);
    }

    [Fact]
    public async Task A_measurement_that_fails_leaves_the_last_one_standing_and_stops_nothing_else_in_the_cycle()
    {
        // The probe is a catalog query; a database that cannot be reached fails it, and the
        // cycle records that and carries on. The last measurement stands until one succeeds.
        using AcmeServerHarness harness = Harness();
        await MeasureAsync(harness, usedBytes: 250, TestContext.Current.CancellationToken);

        harness.DatabaseSize.Failure = new InvalidOperationException("the database is unreachable");
        BackgroundCycleReport report = await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        Assert.False(report.Succeeded);
        Assert.Equal("the database is unreachable", Assert.Single(report.Outcomes, outcome => !outcome.Succeeded).Failure);
        Assert.Contains(
            """"percentage":25,"measuredAt":"2026-03-01T12:00:00Z"""",
            await ReportedCapacityAsync(harness, TestContext.Current.CancellationToken));
    }
}
