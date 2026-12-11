using System.Buffers.Text;
using System.Data.Common;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Renewal;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Renewal;

/// <summary>
/// The daily evaluation of certificates that were not renewed, end to end through the background
/// cycle with a fake clock (ADR 0009): what counts as a successor, a name dropped from it, the
/// three events a certificate gets at most, the summary above twenty, and revocation as the way to
/// retire a host.
/// </summary>
public sealed class RenewalContinuityTests
{
    private const string CertificationAuthority = "CONTOSO-ISSUING-CA";
    private const string AccountA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private const string AccountB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    private static readonly DateTime s_start = new(2026, 3, 1, 12, 0, 0, DateTimeKind.Utc);

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(CertificationAuthority, new CertificateTemplateSpec("AcmeWebServer"));

    /// <summary>
    /// Writes the Issuance Record of a 90-day certificate issued <paramref name="issuedAfterDays"/>
    /// after the harness's start, whose Renewal Window opens 30 days before it expires.
    /// </summary>
    private static async Task<string> IssueAsync(
        AcmeServerHarness harness,
        string accountId,
        string serial,
        int issuedAfterDays,
        RevocationReason? revoked,
        params string[] names)
    {
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();
        AcmeDbContext database = scope.ServiceProvider.GetRequiredService<AcmeDbContext>();
        IssuanceRecord record = RecordOf(accountId, serial, issuedAfterDays, revoked, names);
        database.IssuanceRecords.Add(record);
        await database.SaveChangesAsync(TestContext.Current.CancellationToken);

        return record.Id;
    }

    /// <summary>
    /// Writes the Issuance Records of <paramref name="count"/> certificates as <see cref="IssueAsync"/>
    /// does, in one save, each for a name of its own: the mass case of an outage. All of them are
    /// issued at one moment, or with <paramref name="secondsApart"/> one second after the other.
    /// </summary>
    private static async Task IssueManyAsync(AcmeServerHarness harness, int count, int issuedAfterDays, RevocationReason? revoked, bool secondsApart = false)
    {
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();
        AcmeDbContext database = scope.ServiceProvider.GetRequiredService<AcmeDbContext>();

        for (int index = 0; index < count; index++)
        {
            double issuedAt = issuedAfterDays + (secondsApart ? TimeSpan.FromSeconds(index).TotalDays : 0);
            database.IssuanceRecords.Add(RecordOf(AccountA, "0C" + index.ToString("X4", CultureInfo.InvariantCulture), issuedAt, revoked, $"mass{index:D4}.example.test"));
        }

        await database.SaveChangesAsync(TestContext.Current.CancellationToken);
    }

    private static IssuanceRecord RecordOf(string accountId, string serial, double issuedAfterDays, RevocationReason? revoked, params string[] names)
    {
        DateTime issued = s_start.AddDays(issuedAfterDays);
        Identifier[] identifiers = [.. names.Select(name => new Identifier(IdentifierType.Dns, name))];
        IssuanceRecord record = new()
        {
            Id = Hash("id", serial)[..32],
            OrderId = Hash("order", serial)[..32],
            AccountId = accountId,
            Identifiers = Identifier.Join(identifiers),
            IdentifierSetHash = Identifier.SetHash(identifiers),
            CertificationAuthorityName = CertificationAuthority,
            CertificateTemplateName = "AcmeWebServer",
            CertificateTemplateOid = "1.3.6.1.4.1.311.21.8.1000.1",
            TemplateRevision = 100,
            TemplateOverlapPeriod = TimeSpan.FromDays(30),
            RenewalWindowOpensAtUtc = issued.AddDays(60),
            KeyAlgorithmOid = "1.2.840.10045.2.1 on curve 1.2.840.10045.3.1.7",
            RsaKeySize = 0,
            RequestedExtendedKeyUsages = "",
            ProfileNamed = false,
            ConfigurationString = AcmeServerHarness.ConfigurationStringOf(CertificationAuthority),
            RequestId = 1,
            SerialNumber = serial,
            IssuerKeyIdentifier = Hash("issuer", CertificationAuthority)[..40],
            CertificateThumbprint = Hash("certificate", serial),
            CsrHash = Hash("csr", serial).ToLowerInvariant(),
            IssuedAtUtc = issued,
            NotAfterUtc = issued.AddDays(90),
        };

        if (revoked is RevocationReason reason)
        {
            record.Revoke(reason, issued.AddDays(1));
        }

        return record;
    }

    private static string Hash(string kind, string value) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(kind + "-" + value)));

    /// <summary>Moves the clock to <paramref name="days"/> after the start and runs the background cycle.</summary>
    private static async Task EvaluateAtAsync(AcmeServerHarness harness, double days)
    {
        harness.Clock.SetUtcNow(new DateTimeOffset(s_start.AddDays(days)));
        BackgroundCycleReport report = await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        Assert.True(report.Succeeded, string.Join("; ", report.Outcomes.Where(outcome => !outcome.Succeeded).Select(outcome => outcome.Name)));
    }

    private static async Task<RenewalNotice> NoticeOfAsync(AcmeServerHarness harness, string id)
    {
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();

        return (await scope.ServiceProvider.GetRequiredService<AcmeDbContext>().IssuanceRecords
            .SingleAsync(record => record.Id == id, TestContext.Current.CancellationToken)).RenewalNotice;
    }

    private static IReadOnlyList<int> Written(AcmeServerHarness harness) =>
        [.. harness.AdminEventSink.Written.Select(written => written.Id).Where(id => AdminEvents.AreaOf(id) == AdminEvents.CertificatesAndClientsArea)];

    [Fact]
    public async Task A_certificate_never_renewed_is_written_about_three_times_overdue_expiring_and_expired()
    {
        using AcmeServerHarness harness = Harness();
        string id = await IssueAsync(harness, AccountA, "0A01", 0, null, "www.example.test");

        await EvaluateAtAsync(harness, 0);
        await EvaluateAtAsync(harness, 60.2);
        Assert.Empty(Written(harness));

        await EvaluateAtAsync(harness, 61.2);
        AdminEvent overdue = Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificateRenewalOverdue));
        Assert.Equal($"RenewalOverdue/{CertificationAuthority}/0A01", overdue.Condition);
        Assert.Equal("2026-04-30T18:00:00Z", overdue.Field(AdminFieldNames.Since));
        Assert.Equal(AccountA, overdue.Field(AdminFieldNames.AccountId));
        Assert.Equal("2026-05-30T12:00:00Z", overdue.Field(AdminFieldNames.NotAfter));
        Assert.Equal("dns:www.example.test", overdue.Field(AdminFieldNames.UnrenewedIdentifiers));
        Assert.Equal("-", overdue.Field(AdminFieldNames.SuccessorSerialNumbers));
        Assert.Equal(RenewalNotice.Overdue, await NoticeOfAsync(harness, id));

        // Not repeated: not later the same day, which the schedule does not even evaluate, and not daily.
        await EvaluateAtAsync(harness, 61.5);
        await EvaluateAtAsync(harness, 70);
        await EvaluateAtAsync(harness, 82.5);
        Assert.Single(Written(harness));

        await EvaluateAtAsync(harness, 83.6);
        Assert.Equal(AdminEventLevel.Error, Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificateExpiringUnrenewed)).Level);

        await EvaluateAtAsync(harness, 90.1);
        await EvaluateAtAsync(harness, 95);
        Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificateExpiredUnrenewed));
        Assert.Equal(
            [AdminEvents.CertificateRenewalOverdue.Id, AdminEvents.CertificateExpiringUnrenewed.Id, AdminEvents.CertificateExpiredUnrenewed.Id],
            Written(harness));
        Assert.Equal(RenewalNotice.Expired, await NoticeOfAsync(harness, id));
    }

    [Fact]
    public async Task A_later_certificate_for_the_same_names_from_another_Account_renews_it_without_a_word()
    {
        using AcmeServerHarness harness = Harness();
        string old = await IssueAsync(harness, AccountA, "0A01", 0, null, "www.example.test", "example.test");
        await IssueAsync(harness, AccountB, "0B01", 55, null, "example.test", "www.example.test");

        await EvaluateAtAsync(harness, 61);
        await EvaluateAtAsync(harness, 89);

        Assert.Empty(Written(harness));
        Assert.Equal(RenewalNotice.Resolved, await NoticeOfAsync(harness, old));
    }

    [Fact]
    public async Task A_later_certificate_that_was_revoked_renews_nothing()
    {
        using AcmeServerHarness harness = Harness();
        await IssueAsync(harness, AccountA, "0A01", 0, null, "www.example.test");
        await IssueAsync(harness, AccountA, "0A02", 55, RevocationReason.KeyCompromise, "www.example.test");

        await EvaluateAtAsync(harness, 61);

        Assert.Equal("0A01", Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificateRenewalOverdue)).Field(AdminFieldNames.CertificateSerialNumber));
    }

    [Fact]
    public async Task Later_certificates_that_split_the_names_between_them_renew_it()
    {
        using AcmeServerHarness harness = Harness();
        string old = await IssueAsync(harness, AccountA, "0A01", 0, null, "a.example.test", "b.example.test");
        await IssueAsync(harness, AccountB, "0B01", 50, null, "a.example.test");
        await IssueAsync(harness, AccountA, "0A02", 52, null, "b.example.test", "c.example.test");

        await EvaluateAtAsync(harness, 61);

        Assert.Empty(Written(harness));
        Assert.Equal(RenewalNotice.Resolved, await NoticeOfAsync(harness, old));
    }

    [Fact]
    public async Task A_certificate_issued_between_two_due_ones_renews_the_earlier_of_them()
    {
        // The later certificates are read from the earliest due one on, so one issued before the
        // latest due certificate still renews the earliest. All three are due; the two that nothing
        // renewed are written about. The certificate in between names one more, so that it is not
        // the earliest one's successor for the same Identifier set.
        using AcmeServerHarness harness = Harness();
        string renewed = await IssueAsync(harness, AccountA, "0A01", 0, null, "renewed.example.test");
        await IssueAsync(harness, AccountB, "0B01", 10, null, "renewed.example.test", "added.example.test");
        await IssueAsync(harness, AccountA, "0A02", 20, null, "unrenewed.example.test");

        await EvaluateAtAsync(harness, 81);

        Assert.Equal(
            ["0A02", "0B01"],
            harness.AdminEventSink.Of(AdminEvents.CertificateRenewalOverdue)
                .Select(overdue => overdue.Field(AdminFieldNames.CertificateSerialNumber))
                .Order(StringComparer.Ordinal));
        Assert.Equal(RenewalNotice.Resolved, await NoticeOfAsync(harness, renewed));
    }

    [Fact]
    public async Task A_name_the_later_certificate_dropped_is_reported_alone_with_the_certificate_that_renewed_the_others()
    {
        using AcmeServerHarness harness = Harness();
        await IssueAsync(harness, AccountA, "0A01", 0, null, "www.example.test", "example.test", "old.example.test");
        await IssueAsync(harness, AccountA, "0A02", 50, null, "www.example.test", "example.test");
        await IssueAsync(harness, AccountB, "0B01", 51, null, "unrelated.example.test");

        await EvaluateAtAsync(harness, 61);

        AdminEvent overdue = Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificateRenewalOverdue));
        Assert.Equal("0A01", overdue.Field(AdminFieldNames.CertificateSerialNumber));
        Assert.Equal("dns:old.example.test", overdue.Field(AdminFieldNames.UnrenewedIdentifiers));
        Assert.Equal("0A02", overdue.Field(AdminFieldNames.SuccessorSerialNumbers));
    }

    [Fact]
    public async Task A_renewal_after_the_warning_is_written_as_the_condition_s_end()
    {
        using AcmeServerHarness harness = Harness();
        string old = await IssueAsync(harness, AccountA, "0A01", 0, null, "www.example.test");
        await EvaluateAtAsync(harness, 61);
        await IssueAsync(harness, AccountB, "0B01", 62, null, "www.example.test");

        await EvaluateAtAsync(harness, 62.5);
        await EvaluateAtAsync(harness, 85);

        AdminEvent resolved = Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificateRenewalResolved));
        Assert.Equal(harness.AdminEventSink.Of(AdminEvents.CertificateRenewalOverdue)[0].Condition, resolved.Condition);
        Assert.Equal(RenewalContinuity.Renewed, resolved.Field(AdminFieldNames.Resolution));
        Assert.Equal("0B01", resolved.Field(AdminFieldNames.SuccessorSerialNumbers));
        Assert.Equal([AdminEvents.CertificateRenewalOverdue.Id, AdminEvents.CertificateRenewalResolved.Id], Written(harness));
        Assert.Equal(RenewalNotice.Resolved, await NoticeOfAsync(harness, old));
    }

    [Fact]
    public async Task A_certificate_revoked_before_it_was_due_is_never_written_about()
    {
        using AcmeServerHarness harness = Harness();
        string id = await IssueAsync(harness, AccountA, "0A01", 0, RevocationReason.CessationOfOperation, "www.example.test");

        await EvaluateAtAsync(harness, 61);
        await EvaluateAtAsync(harness, 91);

        Assert.Empty(Written(harness));
        Assert.Equal(RenewalNotice.Resolved, await NoticeOfAsync(harness, id));
    }

    [Fact]
    public async Task Retiring_a_host_by_revoking_its_certificate_for_cessation_of_operation_ends_the_condition()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await client.ObtainCertificateAsync(harness, key, TestContext.Current.CancellationToken, "retired.example.test");
        IssuanceRecord record = await RecordOfAsync(harness);

        // The database hands its times back unspecified; they are UTC.
        DateTime due = RenewalContinuity.DueAt(record.IssuedAtUtc, record.NotAfterUtc, record.RenewalWindowOpensAtUtc);
        harness.Clock.SetUtcNow(new DateTimeOffset(due.Ticks, TimeSpan.Zero).AddMinutes(1));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        Assert.Equal(certificate.SerialNumber, Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificateRenewalOverdue)).Field(AdminFieldNames.CertificateSerialNumber));

        AcmeResponse revoked = await client.PostAsync(
            AcmeServerHarness.BaseUrl + "/acme/revoke-cert",
            $$"""{"certificate":"{{Base64Url.EncodeToString(certificate.RawData)}}","reason":5}""",
            TestContext.Current.CancellationToken);
        Assert.Equal(System.Net.HttpStatusCode.OK, revoked.StatusCode);
        harness.Clock.Advance(RenewalContinuity.EvaluationInterval);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        AdminEvent resolved = Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificateRenewalResolved));
        Assert.Equal(RenewalContinuity.Revoked, resolved.Field(AdminFieldNames.Resolution));
        Assert.Equal("CessationOfOperation", resolved.Field(AdminFieldNames.Reason));
        Assert.Equal(client.AccountId, resolved.Field(AdminFieldNames.AccountId));
    }

    private static async Task<IssuanceRecord> RecordOfAsync(AcmeServerHarness harness)
    {
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();

        return await scope.ServiceProvider.GetRequiredService<AcmeDbContext>().IssuanceRecords.AsNoTracking()
            .SingleAsync(TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task Twenty_certificates_overdue_on_one_day_are_written_singly_and_twenty_one_as_one_summary()
    {
        using AcmeServerHarness harness = Harness();

        for (int index = 0; index < RenewalContinuity.MaximumSingleEvents; index++)
        {
            await IssueAsync(harness, AccountA, "0A" + index.ToString("X2", CultureInfo.InvariantCulture), 0, null, $"host{index:D2}.example.test");
        }

        for (int index = 0; index <= RenewalContinuity.MaximumSingleEvents; index++)
        {
            await IssueAsync(harness, AccountB, "0B" + index.ToString("X2", CultureInfo.InvariantCulture), 10, null, $"other{index:D2}.example.test");
        }

        await EvaluateAtAsync(harness, 61);

        Assert.Equal(RenewalContinuity.MaximumSingleEvents, harness.AdminEventSink.Of(AdminEvents.CertificateRenewalOverdue).Count);
        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.CertificatesRenewalOverdue));

        await EvaluateAtAsync(harness, 71);

        AdminEvent summary = Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificatesRenewalOverdue));
        Assert.Equal("21", summary.Field(AdminFieldNames.Count));
        Assert.Equal(RenewalContinuity.MaximumSingleEvents, summary.Field(AdminFieldNames.Certificates)!.Split("; ").Length);
        Assert.Equal(RenewalContinuity.MaximumSingleEvents, harness.AdminEventSink.Of(AdminEvents.CertificateRenewalOverdue).Count);

        // The 21 were written about in the summary: the next day writes nothing about them singly.
        await EvaluateAtAsync(harness, 72);
        Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificatesRenewalOverdue));
        Assert.Equal(RenewalContinuity.MaximumSingleEvents, harness.AdminEventSink.Of(AdminEvents.CertificateRenewalOverdue).Count);
    }

    [Fact]
    public async Task One_evaluation_writes_at_most_twenty_single_events_across_its_steps_and_summarises_the_step_that_does_not_fit()
    {
        using AcmeServerHarness harness = Harness();

        for (int index = 0; index < 15; index++)
        {
            await IssueAsync(harness, AccountA, "0A" + index.ToString("X2", CultureInfo.InvariantCulture), 0, null, $"host{index:D2}.example.test");
        }

        await EvaluateAtAsync(harness, 61);
        Assert.Equal(15, harness.AdminEventSink.Of(AdminEvents.CertificateRenewalOverdue).Count);

        for (int index = 0; index < 10; index++)
        {
            await IssueAsync(harness, AccountB, "0B" + index.ToString("X2", CultureInfo.InvariantCulture), 20, null, $"other{index:D2}.example.test");
        }

        // The first fifteen now expire within seven days and the other ten are overdue: fifteen
        // single Errors leave room for five, so the ten are one summary.
        await EvaluateAtAsync(harness, 85);

        Assert.Equal(15, harness.AdminEventSink.Of(AdminEvents.CertificateExpiringUnrenewed).Count);
        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.CertificatesExpiringUnrenewed));
        Assert.Equal(15, harness.AdminEventSink.Of(AdminEvents.CertificateRenewalOverdue).Count);
        Assert.Equal("10", Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificatesRenewalOverdue)).Field(AdminFieldNames.Count));
    }

    [Theory]
    [InlineData(2)]
    [InlineData(21)]
    public async Task Events_held_back_by_the_hourly_cap_are_written_at_the_first_background_cycle_after_the_hour_not_the_next_day(int count)
    {
        using AcmeServerHarness harness = Harness();
        List<string> ids = [];

        for (int index = 0; index < count; index++)
        {
            ids.Add(await IssueAsync(harness, AccountA, "0A" + index.ToString("X2", CultureInfo.InvariantCulture), 0, null, $"host{index:D2}.example.test"));
        }

        AdminEventFloodControl floodControl = harness.Services.GetRequiredService<AdminEventFloodControl>();
        AdminEventDefinition filler = new(6999, "Filler", AdminEventLevel.Information, []);

        harness.Clock.SetUtcNow(new DateTimeOffset(s_start.AddDays(61)));

        for (int index = 0; index < AdminEventFloodControl.CapPerWindow; index++)
        {
            floodControl.Occur(filler.Create(AdminEventEnvelope.ForOccurrence($"fill/{index}", harness.Clock.GetUtcNow(), "fill")));
        }

        await EvaluateAtAsync(harness, 61);
        Assert.Empty(Written(harness));
        Assert.Equal(RenewalNotice.None, await NoticeOfAsync(harness, ids[0]));

        await EvaluateAtAsync(harness, 61 + (61.0 / (24 * 60)));

        Assert.Equal(
            count is 2 ? [AdminEvents.CertificateRenewalOverdue.Id, AdminEvents.CertificateRenewalOverdue.Id] : [AdminEvents.CertificatesRenewalOverdue.Id],
            Written(harness));
        Assert.Equal(RenewalNotice.Overdue, await NoticeOfAsync(harness, ids[^1]));
    }

    [Fact]
    public async Task Events_of_two_steps_both_held_back_by_the_hourly_cap_are_written_at_the_first_background_cycle_after_the_hour()
    {
        // One certificate is overdue and the other expires within seven days: two steps of one
        // evaluation, each held back. Either one held back keeps the evaluation due.
        using AcmeServerHarness harness = Harness();
        string overdue = await IssueAsync(harness, AccountA, "0A01", 0, null, "overdue.example.test");
        string expiring = await IssueAsync(harness, AccountA, "0A02", -24, null, "expiring.example.test");
        AdminEventFloodControl floodControl = harness.Services.GetRequiredService<AdminEventFloodControl>();
        AdminEventDefinition filler = new(6999, "Filler", AdminEventLevel.Information, []);

        harness.Clock.SetUtcNow(new DateTimeOffset(s_start.AddDays(61)));

        for (int index = 0; index < AdminEventFloodControl.CapPerWindow; index++)
        {
            floodControl.Occur(filler.Create(AdminEventEnvelope.ForOccurrence($"fill/{index}", harness.Clock.GetUtcNow(), "fill")));
        }

        await EvaluateAtAsync(harness, 61);
        Assert.Empty(Written(harness));

        await EvaluateAtAsync(harness, 61 + (61.0 / (24 * 60)));

        Assert.Equal(
            ((int[])[AdminEvents.CertificateExpiringUnrenewed.Id, AdminEvents.CertificateRenewalOverdue.Id]).Order(),
            Written(harness).Order());
        Assert.Equal(RenewalNotice.Overdue, await NoticeOfAsync(harness, overdue));
        Assert.Equal(RenewalNotice.Expiring, await NoticeOfAsync(harness, expiring));
    }

    [Theory]
    [InlineData(2)]
    [InlineData(21)]
    public async Task Events_held_back_by_the_hourly_cap_are_counted_once_in_its_summary_however_often_the_evaluation_retries_within_the_hour(int count)
    {
        using AcmeServerHarness harness = Harness();

        for (int index = 0; index < count; index++)
        {
            await IssueAsync(harness, AccountA, "0A" + index.ToString("X2", CultureInfo.InvariantCulture), 0, null, $"host{index:D2}.example.test");
        }

        AdminEventFloodControl floodControl = harness.Services.GetRequiredService<AdminEventFloodControl>();
        AdminEventDefinition filler = new(6999, "Filler", AdminEventLevel.Information, []);

        harness.Clock.SetUtcNow(new DateTimeOffset(s_start.AddDays(61)));

        for (int index = 0; index < AdminEventFloodControl.CapPerWindow; index++)
        {
            floodControl.Occur(filler.Create(AdminEventEnvelope.ForOccurrence($"fill/{index}", harness.Clock.GetUtcNow(), "fill")));
        }

        // Held back, the evaluation runs again at every background cycle of the hour.
        foreach (int minutes in (int[])[0, 1, 2, 30, 59])
        {
            await EvaluateAtAsync(harness, 61 + (minutes / (24.0 * 60)));
        }

        Assert.Empty(Written(harness));

        await EvaluateAtAsync(harness, 61 + (61.0 / (24 * 60)));

        AdminEvent summary = Assert.Single(harness.AdminEventSink.Of(AdminEvents.AdminEventsSuppressed));
        Assert.Contains(
            count is 2 ? $"{AdminEvents.CertificateRenewalOverdue.Id}=2" : $"{AdminEvents.CertificatesRenewalOverdue.Id}=1",
            summary.Field(AdminFieldNames.SuppressedEventIds)!.Split(' '));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(21)]
    public async Task An_event_the_channel_refuses_leaves_the_certificates_to_the_next_day(int count)
    {
        using AcmeServerHarness harness = Harness();

        for (int index = 0; index < count; index++)
        {
            await IssueAsync(harness, AccountA, "0A" + index.ToString("X2", CultureInfo.InvariantCulture), 0, null, $"host{index:D2}.example.test");
        }

        harness.AdminEventSink.ThrowOnWrite = new InvalidOperationException("The channel is not registered.");
        await EvaluateAtAsync(harness, 61);
        harness.AdminEventSink.ThrowOnWrite = null;

        await EvaluateAtAsync(harness, 61.5);
        Assert.Empty(Written(harness));

        await EvaluateAtAsync(harness, 62);
        Assert.Equal(
            count is 1 ? AdminEvents.CertificateRenewalOverdue.Id : AdminEvents.CertificatesRenewalOverdue.Id,
            Assert.Single(Written(harness)));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(21)]
    public async Task A_certificate_another_node_moved_meanwhile_is_left_to_that_node(int count)
    {
        MovedMeanwhile meanwhile = new();
        using AcmeServerHarness harness = Harness().WithDatabaseInterceptor(meanwhile);

        for (int index = 0; index < count; index++)
        {
            await IssueAsync(harness, AccountA, "0A" + index.ToString("X2", CultureInfo.InvariantCulture), 0, null, $"host{index:D2}.example.test");
        }

        harness.Clock.SetUtcNow(new DateTimeOffset(s_start.AddDays(61)));
        meanwhile.Armed = true;
        BackgroundCycleReport report = await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        Assert.True(meanwhile.Moved);
        Assert.Empty(Written(harness));
        Assert.True(report.Succeeded, string.Join("; ", report.Outcomes.Where(outcome => !outcome.Succeeded).Select(outcome => outcome.Name)));
    }

    [Fact]
    public async Task Of_certificates_another_node_moved_in_part_this_node_writes_about_the_rest_only()
    {
        MovedMeanwhile meanwhile = new() { Only = "0A00" };
        using AcmeServerHarness harness = Harness().WithDatabaseInterceptor(meanwhile);
        await IssueAsync(harness, AccountA, "0A00", 0, null, "host00.example.test");
        await IssueAsync(harness, AccountA, "0A01", 0, null, "host01.example.test");

        harness.Clock.SetUtcNow(new DateTimeOffset(s_start.AddDays(61)));
        meanwhile.Armed = true;
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        Assert.True(meanwhile.Moved);
        Assert.Equal("0A01", Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificateRenewalOverdue)).Field(AdminFieldNames.CertificateSerialNumber));
    }

    [Fact]
    public async Task Certificates_renewed_or_revoked_in_a_backlog_are_settled_in_statements_of_one_batch_each()
    {
        StatementCounter statements = new();
        using AcmeServerHarness harness = Harness().WithDatabaseInterceptor(statements);
        int backlog = (2 * IssuanceRecordStore.RenewalSettlementBatchSize) + 1;
        await IssueManyAsync(harness, backlog, 0, RevocationReason.CessationOfOperation, secondsApart: true);

        await EvaluateAtAsync(harness, 61);

        Assert.Equal(3, statements.Settling);
        Assert.Empty(Written(harness));
        Assert.Equal(backlog, await CountAsync(harness, RenewalNotice.Resolved));
    }

    [Fact]
    public async Task A_settlement_batch_larger_than_its_size_for_the_certificates_tied_with_its_last_one_does_not_end_the_evaluation_s_settling()
    {
        // A batch settles every record whose window opened with its last one's (ADR 0021): one
        // more than a batch issued at one moment are settled in one statement that comes back
        // larger than the batch size, which is not the short batch that ends the settling, so the
        // certificate issued a day later is settled in the same evaluation.
        StatementCounter statements = new();
        using AcmeServerHarness harness = Harness().WithDatabaseInterceptor(statements);
        await IssueManyAsync(harness, IssuanceRecordStore.RenewalSettlementBatchSize + 1, 0, RevocationReason.CessationOfOperation);
        await IssueAsync(harness, AccountA, "0D01", 1, RevocationReason.CessationOfOperation, "later.example.test");

        await EvaluateAtAsync(harness, 61);

        Assert.Equal(2, statements.Settling);
        Assert.Empty(Written(harness));
        Assert.Equal(IssuanceRecordStore.RenewalSettlementBatchSize + 2, await CountAsync(harness, RenewalNotice.Resolved));
    }

    [Fact]
    public async Task The_notices_of_a_mass_case_move_in_statements_of_one_batch_each_and_back_the_same_way()
    {
        StatementCounter statements = new();
        using AcmeServerHarness harness = Harness().WithDatabaseInterceptor(statements);
        int overdue = (2 * IssuanceRecordStore.RenewalNoticeBatchSize) + 1;
        await IssueManyAsync(harness, overdue, 0, null);

        harness.AdminEventSink.ThrowOnWrite = new InvalidOperationException("The channel is not registered.");
        await EvaluateAtAsync(harness, 61);
        harness.AdminEventSink.ThrowOnWrite = null;

        Assert.Equal(6, statements.Moving);
        Assert.Equal(overdue, await CountAsync(harness, RenewalNotice.None));

        await EvaluateAtAsync(harness, 62);

        Assert.Equal(9, statements.Moving);
        Assert.Equal(overdue.ToString(CultureInfo.InvariantCulture), Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificatesRenewalOverdue)).Field(AdminFieldNames.Count));
        Assert.Equal(overdue, await CountAsync(harness, RenewalNotice.Overdue));
    }

    private static async Task<int> CountAsync(AcmeServerHarness harness, RenewalNotice notice)
    {
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();

        return await scope.ServiceProvider.GetRequiredService<AcmeDbContext>().IssuanceRecords
            .CountAsync(record => record.RenewalNotice == notice, TestContext.Current.CancellationToken);
    }

    /// <summary>
    /// Counts the statements that set a renewal notice: those that settle, which ask after a later
    /// certificate, and those that move it, which do not.
    /// </summary>
    private sealed class StatementCounter : DbCommandInterceptor
    {
        public int Settling { get; private set; }

        public int Moving { get; private set; }

        public override ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default)
        {
            if (command.CommandText.StartsWith("UPDATE", StringComparison.Ordinal) && command.CommandText.Contains("RenewalNotice", StringComparison.Ordinal))
            {
                if (command.CommandText.Contains("EXISTS", StringComparison.Ordinal))
                {
                    Settling++;
                }
                else
                {
                    Moving++;
                }
            }

            return base.NonQueryExecutingAsync(command, eventData, result, cancellationToken);
        }
    }

    /// <summary>
    /// Once armed, settles every Issuance Record just before the evaluation moves the first one, the
    /// way another node evaluating at the same time would.
    /// </summary>
    private sealed class MovedMeanwhile : DbCommandInterceptor
    {
        public bool Armed { get; set; }

        /// <summary>The serial number of the one certificate the other node moves, or null for all of them.</summary>
        public string? Only { get; init; }

        public bool Moved { get; private set; }

        public override async ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default)
        {
            // The first statement that sets a notice and asks after no later certificate is a move;
            // the settling statement looks for one.
            if (Armed
                && command.CommandText.Contains("RenewalNotice", StringComparison.Ordinal)
                && !command.CommandText.Contains("EXISTS", StringComparison.Ordinal))
            {
                Armed = false;
                await using DbCommand other = command.Connection!.CreateCommand();
                other.Transaction = command.Transaction;
                other.CommandText = Only is null
                    ? "UPDATE IssuanceRecords SET RenewalNotice = 'Resolved'"
                    : $"UPDATE IssuanceRecords SET RenewalNotice = 'Resolved' WHERE SerialNumber = '{Only}'";
                await other.ExecuteNonQueryAsync(cancellationToken);
                Moved = true;
            }

            return result;
        }
    }
}
