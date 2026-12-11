using System.Data.Common;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// A certificate the Certification Authority issued whose Issuance Record could not be saved: the
/// database at its size cap, unreachable for a moment, or refusing the row. Nothing would account
/// for the certificate, so it is handled like one issued after its Order was given up (ADR 0014,
/// ADR 0061): revoked when revocation is enabled, audited either way, and the Order fails. The
/// failure is injected where the save would meet it, on whichever database the suite runs against.
/// </summary>
public sealed class IssuanceRecordSaveFailureTests
{
    private const string DnsName = "www.example.test";
    private const string ConfigurationString = "ca.example.test\\CONTOSO-ISSUING-CA";

    private const string Detail =
        "The ACME Server could not record the certificate it was issued. An administrator of this ACME Server can see the cause " +
        "in its Readiness Report and Diagnostic Log. Place a new Order.";

    private static AcmeServerHarness Harness(IssuanceRecordSave save, bool revocationEnabled = true) =>
        new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer"))
            .WithSetting("Acme:Revocation:Enabled", revocationEnabled ? "true" : "false")
            .WithDatabaseInterceptor(save);

    private static async Task<(AcmeResponse Order, byte[] Csr)> ReadyOrderAsync(
        AcmeServerHarness harness,
        AcmeTestClient client,
        CancellationToken cancellationToken,
        string? replaces = null)
    {
        if (client.AccountUrl is null)
        {
            await client.RegisterAsync(cancellationToken);
        }

        AcmeResponse order = await client.MakeReadyReplacingAsync(harness, replaces, cancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();

        return (order, CertificateSigningRequests.WithoutSubject(key, DnsName));
    }

    private static async Task<int> StoredIssuanceRecordsAsync(AcmeServerHarness harness, CancellationToken cancellationToken)
    {
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();

        return await scope.ServiceProvider.GetRequiredService<AcmeDbContext>().IssuanceRecords.CountAsync(cancellationToken);
    }

    private static void AssertNothingCalledUnreadable(AcmeServerHarness harness) =>
        Assert.DoesNotContain(harness.Log.Entries, entry => entry.Message.Contains("returned for request", StringComparison.Ordinal));

    [Fact]
    public async Task A_certificate_whose_Issuance_Record_cannot_be_saved_is_revoked_and_the_Order_fails_with_serverInternal()
    {
        IssuanceRecordSave save = new() { Failures = 1 };
        using AcmeServerHarness harness = Harness(save);
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);

        AcmeResponse finalized = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);
        AcmeResponse polled = await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.InternalServerError, finalized.StatusCode);
        Assert.Equal(
            $$"""{"type":"urn:ietf:params:acme:error:serverInternal","detail":"{{Detail}}","status":500}""",
            finalized.Body);
        Assert.DoesNotContain("revoke", finalized.Body, StringComparison.OrdinalIgnoreCase);
        Assert.StartsWith("""{"status":"invalid",""", polled.Body);
        Assert.EndsWith(
            $$$""","error":{"type":"urn:ietf:params:acme:error:serverInternal","detail":"{{{Detail}}}"},"profile":"AcmeWebServer"}""",
            polled.Body);
        Assert.DoesNotContain("\"certificate\":", polled.Body);
        Assert.Equal(0, await StoredIssuanceRecordsAsync(harness, TestContext.Current.CancellationToken));

        X509Certificate2 issued = Assert.Single(harness.CertificationAuthorityClient.Issued);
        Assert.Equal([(ConfigurationString, issued.SerialNumber, RevocationReason.Unspecified)], harness.CertificationAuthorityClient.Revocations);
        AuditEvent revoked = harness.AuditSink.One(AuditEvents.CertificateRevoked);
        Assert.Equal(issued.SerialNumber, revoked.Field(AuditFieldNames.CertificateSerialNumber));
        Assert.Equal("AcmeServer", revoked.Field(AuditFieldNames.RevokedBy));
        Assert.Equal(client.AccountId, revoked.Field(AuditFieldNames.OrderingAccountId));
        Assert.Empty(harness.AuditSink.Of(AuditEvents.SubmissionOrphaned));
        Assert.Empty(harness.AuditSink.Of(AuditEvents.CertificateIssued));

        LogCaptureEntry logged = Assert.Single(harness.Log.Entries, entry => entry.Message.Contains("could not be saved", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Error, logged.Level);
        Assert.Contains($"The Issuance Record of certificate {issued.SerialNumber} (request 4711)", logged.Message, StringComparison.Ordinal);
        Assert.Contains("CONTOSO-ISSUING-CA", logged.Message, StringComparison.Ordinal);
        Assert.Contains(order.Location![(order.Location!.LastIndexOf('/') + 1)..], logged.Message, StringComparison.Ordinal);
        Assert.Contains(IssuanceRecordSave.Message, logged.Exception, StringComparison.Ordinal);
        AssertNothingCalledUnreadable(harness);
        Assert.DoesNotContain(harness.Log.Entries, entry => entry.Message.Contains("had been stored", StringComparison.Ordinal));
        Assert.DoesNotContain(harness.Log.Entries, entry => entry.Message.Contains("could not be checked", StringComparison.Ordinal));
    }

    [Fact]
    public async Task With_revocation_disabled_the_certificate_is_audited_as_orphaned_and_the_Order_fails_the_same_way()
    {
        IssuanceRecordSave save = new() { Failures = 1 };
        using AcmeServerHarness harness = Harness(save, revocationEnabled: false);
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);

        AcmeResponse finalized = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);
        AcmeResponse polled = await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.InternalServerError, finalized.StatusCode);
        Assert.Equal(
            $$"""{"type":"urn:ietf:params:acme:error:serverInternal","detail":"{{Detail}}","status":500}""",
            finalized.Body);
        Assert.StartsWith("""{"status":"invalid",""", polled.Body);
        Assert.Contains(Detail, polled.Body, StringComparison.Ordinal);

        X509Certificate2 issued = Assert.Single(harness.CertificationAuthorityClient.Issued);
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);
        Assert.Empty(harness.AuditSink.Of(AuditEvents.CertificateRevoked));
        AuditEvent orphaned = harness.AuditSink.One(AuditEvents.SubmissionOrphaned);
        Assert.Equal(issued.SerialNumber, orphaned.Field(AuditFieldNames.CertificateSerialNumber));
        Assert.Equal(client.AccountId, orphaned.Field(AuditFieldNames.AccountId));
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(csr)), orphaned.Field(AuditFieldNames.CsrHash));
        Assert.Contains(
            harness.Log.Entries,
            entry => entry.Level is LogLevel.Error
                && entry.Message.Contains("requires manual revocation", StringComparison.Ordinal)
                && entry.Message.Contains(issued.SerialNumber, StringComparison.Ordinal));
        AssertNothingCalledUnreadable(harness);
    }

    [Fact]
    public async Task The_Predecessor_Certificate_is_not_left_marked_replaced_by_an_Order_whose_certificate_was_not_recorded()
    {
        // The mark is written in the same save as the record; once that save fails, it must not
        // ride along with the save that fails the Order.
        IssuanceRecordSave save = new();
        using AcmeServerHarness harness = Harness(save);
        using AcmeTestClient client = new(harness);
        (AcmeResponse first, byte[] firstCsr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, (await client.FinalizeAsync(first, firstCsr, TestContext.Current.CancellationToken)).StatusCode);
        X509Certificate2 predecessor = harness.CertificationAuthorityClient.Issued[^1];
        (AcmeResponse renewal, byte[] renewalCsr) = await ReadyOrderAsync(
            harness,
            client,
            TestContext.Current.CancellationToken,
            replaces: AcmeTestClient.CertificateIdOf(predecessor));
        save.Failures = 1;

        AcmeResponse finalized = await client.FinalizeAsync(renewal, renewalCsr, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.InternalServerError, finalized.StatusCode);
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();
        IssuanceRecord? record = await scope.ServiceProvider
            .GetRequiredService<IssuanceRecordStore>()
            .FindByCertificateThumbprintAsync(IssuedCertificate.ThumbprintOf(predecessor), TestContext.Current.CancellationToken);
        Assert.NotNull(record);
        Assert.False(record.IsReplaced);
        Assert.Equal(1, await StoredIssuanceRecordsAsync(harness, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task When_failing_the_Order_cannot_be_saved_either_the_Audit_Event_is_written_and_the_orphan_sweep_fails_the_Order()
    {
        // The database is down for both saves. The client gets the answer to any unhandled failure,
        // the revocation is audited before the Order is touched, and the Order is left processing
        // for the sweep that fails a submission nothing finished.
        IssuanceRecordSave save = new() { Failures = 2 };
        using AcmeServerHarness harness = Harness(save);
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);

        AcmeResponse finalized = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);
        AcmeResponse polledBefore = await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromMinutes(5));
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        AcmeResponse polledAfter = await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken);

        Assert.Equal(0, save.Failures);
        Assert.Equal(HttpStatusCode.InternalServerError, finalized.StatusCode);
        Assert.DoesNotContain(Detail, finalized.Body, StringComparison.Ordinal);
        X509Certificate2 issued = Assert.Single(harness.CertificationAuthorityClient.Issued);
        Assert.Equal(issued.SerialNumber, harness.AuditSink.One(AuditEvents.CertificateRevoked).Field(AuditFieldNames.CertificateSerialNumber));
        Assert.StartsWith("""{"status":"processing",""", polledBefore.Body);
        Assert.StartsWith("""{"status":"invalid",""", polledAfter.Body);
        Assert.Contains("The ACME Server lost track of this Order's submission", polledAfter.Body, StringComparison.Ordinal);
        Assert.Equal(0, await StoredIssuanceRecordsAsync(harness, TestContext.Current.CancellationToken));
        AssertNothingCalledUnreadable(harness);
    }

    [Fact]
    public async Task A_Chain_Certificate_insert_that_throws_something_other_than_an_update_failure_still_leaves_the_Issuance_Record_saved()
    {
        // Inserting a Chain Certificate can never cost an Issuance Record (ADR 0022). The store
        // hands back what EF Core reports as an update failure; a dropped connection is not one and
        // comes through as thrown, and is a failed insert all the same: logged, and the record is
        // saved. Were the database really down, the save would fail next, and that path is above.
        ChainCertificateInsert insert = new();
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer"))
            .WithSetting("Acme:Revocation:Enabled", "true")
            .WithDatabaseInterceptor(insert);
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);

        AcmeResponse finalized = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.True(insert.Thrown);
        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        Assert.StartsWith("""{"status":"valid",""", finalized.Body);
        Assert.Equal(1, await StoredIssuanceRecordsAsync(harness, TestContext.Current.CancellationToken));

        X509Certificate2 issued = Assert.Single(harness.CertificationAuthorityClient.Issued);
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);
        Assert.Empty(harness.AuditSink.Of(AuditEvents.CertificateRevoked));
        Assert.Empty(harness.AuditSink.Of(AuditEvents.SubmissionOrphaned));
        Assert.Equal(issued.SerialNumber, harness.AuditSink.One(AuditEvents.CertificateIssued).Field(AuditFieldNames.CertificateSerialNumber));
        LogCaptureEntry logged = Assert.Single(
            harness.Log.Entries,
            entry => entry.Message.Contains($"A Chain Certificate of certificate {issued.SerialNumber} (request 4711)", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Warning, logged.Level);
        Assert.Contains(ChainCertificateInsert.Message, logged.Exception, StringComparison.Ordinal);
        Assert.DoesNotContain(harness.Log.Entries, entry => entry.Message.Contains("could not be saved", StringComparison.Ordinal));
        AssertNothingCalledUnreadable(harness);
    }

    [Fact]
    public async Task A_save_that_committed_but_reported_a_failure_is_an_issuance_like_any_other_and_nothing_is_revoked()
    {
        // The database commits, and the connection drops before the acknowledgement: the save
        // throws although the record, the Order going valid and the Predecessor Certificate's mark
        // are all stored. Looking the record up again finds it (ADR 0061).
        CommittedSave save = new();
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer"))
            .WithSetting("Acme:Revocation:Enabled", "true")
            .WithDatabaseInterceptor(save);
        using AcmeTestClient client = new(harness);
        (AcmeResponse first, byte[] firstCsr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, (await client.FinalizeAsync(first, firstCsr, TestContext.Current.CancellationToken)).StatusCode);
        X509Certificate2 predecessor = harness.CertificationAuthorityClient.Issued[^1];
        (AcmeResponse renewal, byte[] renewalCsr) = await ReadyOrderAsync(
            harness,
            client,
            TestContext.Current.CancellationToken,
            replaces: AcmeTestClient.CertificateIdOf(predecessor));
        save.Armed = true;

        AcmeResponse finalized = await client.FinalizeAsync(renewal, renewalCsr, TestContext.Current.CancellationToken);
        AcmeResponse polled = await client.PostAsync(renewal.Location!, "", TestContext.Current.CancellationToken);

        Assert.True(save.Thrown);
        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        Assert.StartsWith("""{"status":"valid",""", finalized.Body);
        Assert.StartsWith("""{"status":"valid",""", polled.Body);
        AcmeResponse certificate = await client.PostAsync(RawJson.Text(polled.Body, "certificate"), "", TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, certificate.StatusCode);
        Assert.Equal(2, await StoredIssuanceRecordsAsync(harness, TestContext.Current.CancellationToken));

        X509Certificate2 issued = harness.CertificationAuthorityClient.Issued[^1];
        await using (AsyncServiceScope scope = harness.Services.CreateAsyncScope())
        {
            IssuanceRecordStore records = scope.ServiceProvider.GetRequiredService<IssuanceRecordStore>();
            Assert.NotNull(await records.FindByCertificateThumbprintAsync(IssuedCertificate.ThumbprintOf(issued), TestContext.Current.CancellationToken));
            IssuanceRecord? replaced = await records.FindByCertificateThumbprintAsync(
                IssuedCertificate.ThumbprintOf(predecessor),
                TestContext.Current.CancellationToken);
            Assert.True(replaced!.IsReplaced);
        }

        Assert.Empty(harness.CertificationAuthorityClient.Revocations);
        Assert.Empty(harness.AuditSink.Of(AuditEvents.CertificateRevoked));
        Assert.Empty(harness.AuditSink.Of(AuditEvents.SubmissionOrphaned));
        AuditEvent issuedEvent = harness.AuditSink.Of(AuditEvents.CertificateIssued)[^1];
        Assert.Equal(issued.SerialNumber, issuedEvent.Field(AuditFieldNames.CertificateSerialNumber));
        Assert.Equal(predecessor.SerialNumber, issuedEvent.Field(AuditFieldNames.PredecessorCertificateSerialNumber));

        LogCaptureEntry logged = Assert.Single(
            harness.Log.Entries,
            entry => entry.Message.Contains("reported a failure, but the record had been stored", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Warning, logged.Level);
        Assert.Contains($"The save of the Issuance Record of certificate {issued.SerialNumber} (request ", logged.Message, StringComparison.Ordinal);
        Assert.Contains(CommittedSave.Message, logged.Exception, StringComparison.Ordinal);
        Assert.DoesNotContain(harness.Log.Entries, entry => entry.Message.Contains("could not be saved", StringComparison.Ordinal));
        Assert.DoesNotContain(harness.Log.Entries, entry => entry.Message.Contains("could not be checked", StringComparison.Ordinal));
        AssertNothingCalledUnreadable(harness);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task When_the_record_cannot_be_looked_up_either_the_save_is_taken_as_failed(bool revocationEnabled)
    {
        // Unknown whether the save committed: the database is still unreachable. An outage is far
        // more common than a lost acknowledgement, so the certificate is revoked when revocation is
        // enabled, and audited as orphaned when it is not (ADR 0061).
        IssuanceRecordSave save = new() { Failures = 1 };
        IssuanceRecordLookup lookup = new(save);
        using AcmeServerHarness harness = Harness(save, revocationEnabled).WithDatabaseInterceptor(lookup);
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);

        AcmeResponse finalized = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);
        AcmeResponse polled = await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken);

        Assert.True(lookup.Thrown);
        Assert.Equal(HttpStatusCode.InternalServerError, finalized.StatusCode);
        Assert.Equal(
            $$"""{"type":"urn:ietf:params:acme:error:serverInternal","detail":"{{Detail}}","status":500}""",
            finalized.Body);
        Assert.StartsWith("""{"status":"invalid",""", polled.Body);
        Assert.Equal(0, await StoredIssuanceRecordsAsync(harness, TestContext.Current.CancellationToken));

        X509Certificate2 issued = Assert.Single(harness.CertificationAuthorityClient.Issued);
        Assert.Empty(harness.AuditSink.Of(AuditEvents.CertificateIssued));

        if (revocationEnabled)
        {
            Assert.Equal([(ConfigurationString, issued.SerialNumber, RevocationReason.Unspecified)], harness.CertificationAuthorityClient.Revocations);
            Assert.Equal(issued.SerialNumber, harness.AuditSink.One(AuditEvents.CertificateRevoked).Field(AuditFieldNames.CertificateSerialNumber));
            Assert.Empty(harness.AuditSink.Of(AuditEvents.SubmissionOrphaned));
        }
        else
        {
            Assert.Empty(harness.CertificationAuthorityClient.Revocations);
            Assert.Equal(issued.SerialNumber, harness.AuditSink.One(AuditEvents.SubmissionOrphaned).Field(AuditFieldNames.CertificateSerialNumber));
            Assert.Empty(harness.AuditSink.Of(AuditEvents.CertificateRevoked));
        }

        LogCaptureEntry lookupFailed = Assert.Single(harness.Log.Entries, entry => entry.Message.Contains("could not be checked", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Warning, lookupFailed.Level);
        Assert.Contains($"Whether the Issuance Record of certificate {issued.SerialNumber} (request 4711)", lookupFailed.Message, StringComparison.Ordinal);
        Assert.Contains(IssuanceRecordLookup.Message, lookupFailed.Exception, StringComparison.Ordinal);
        LogCaptureEntry notSaved = Assert.Single(harness.Log.Entries, entry => entry.Message.Contains("could not be saved", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Error, notSaved.Level);
        Assert.Contains(IssuanceRecordSave.Message, notSaved.Exception, StringComparison.Ordinal);
        Assert.DoesNotContain(harness.Log.Entries, entry => entry.Message.Contains("had been stored", StringComparison.Ordinal));
        AssertNothingCalledUnreadable(harness);
    }

    /// <summary>
    /// Lets the save that carries a new Issuance Record commit, and then throws what a connection
    /// dropped before the acknowledgement throws: from <c>SavedChangesAsync</c>, after the commit.
    /// </summary>
    private sealed class CommittedSave : SaveChangesInterceptor
    {
        public const string Message = "A transport-level error has occurred when receiving results from the server.";

        private bool _carriesRecord;

        public bool Armed { get; set; }

        public bool Thrown { get; private set; }

        public override ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default)
        {
            _carriesRecord = Armed
                && !Thrown
                && eventData.Context!.ChangeTracker.Entries<IssuanceRecord>().Any(entry => entry.State is EntityState.Added);

            return ValueTask.FromResult(result);
        }

        public override ValueTask<int> SavedChangesAsync(
            SaveChangesCompletedEventData eventData,
            int result,
            CancellationToken cancellationToken = default)
        {
            if (_carriesRecord)
            {
                _carriesRecord = false;
                Thrown = true;

                throw new InvalidOperationException(Message);
            }

            return ValueTask.FromResult(result);
        }
    }

    /// <summary>
    /// Fails the first query of the Issuance Records once <paramref name="save"/> has failed a save:
    /// the database still unreachable when the record is looked up again.
    /// </summary>
    private sealed class IssuanceRecordLookup(IssuanceRecordSave save) : DbCommandInterceptor
    {
        public const string Message = "A network-related or instance-specific error occurred while establishing a connection to SQL Server.";

        public bool Thrown { get; private set; }

        public override ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default)
        {
            if (save.Failed && !Thrown && command.CommandText.Contains("IssuanceRecords", StringComparison.Ordinal))
            {
                Thrown = true;

                throw new InvalidOperationException(Message);
            }

            return ValueTask.FromResult(result);
        }
    }

    /// <summary>
    /// Throws from the first insert of a Chain Certificate what a dropped connection throws, which
    /// EF Core does not wrap as an update failure.
    /// </summary>
    private sealed class ChainCertificateInsert : SaveChangesInterceptor
    {
        public const string Message = "The connection was closed by the server.";

        public bool Thrown { get; private set; }

        public override ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default)
        {
            if (!Thrown && eventData.Context!.ChangeTracker.Entries<ChainCertificate>().Any(entry => entry.State is EntityState.Added))
            {
                Thrown = true;

                throw new InvalidOperationException(Message);
            }

            return ValueTask.FromResult(result);
        }
    }

    /// <summary>
    /// Fails the save that carries a new Issuance Record, and every save after it, until
    /// <see cref="Failures"/> are spent: where a full or unreachable database would fail them.
    /// </summary>
    private sealed class IssuanceRecordSave : SaveChangesInterceptor
    {
        public const string Message = "Could not allocate space for object 'dbo.IssuanceRecords' because the 'PRIMARY' filegroup is full.";

        private bool _failing;

        public int Failures { get; set; }

        /// <summary>Whether a save has been failed yet.</summary>
        public bool Failed { get; private set; }

        public override ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default)
        {
            _failing |= Failures > 0
                && eventData.Context!.ChangeTracker.Entries<IssuanceRecord>().Any(entry => entry.State is EntityState.Added);

            if (_failing && Failures > 0)
            {
                Failures--;
                Failed = true;

                throw new DbUpdateException(Message);
            }

            return ValueTask.FromResult(result);
        }
    }
}
