using System.Buffers.Text;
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
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Revocation;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;
using Authorization = TameMyCerts.Acme.Domain.Orders.Authorization;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// What the ACME Server records once the Certification Authority has revoked a certificate: the
/// Issuance Record's mark, written by a conditional update of its own that exactly one request
/// wins, then the Audit Event, then the Authorizations a third party's proof of control takes from
/// the Account that ordered the certificate, each saved on its own. The Audit Event follows the
/// Certification Authority, not the database: a failed write is logged and answered, and costs
/// the operator nothing of the audit trail.
/// </summary>
public sealed class RevocationRecordTests
{
    private const string DnsName = "www.example.test";
    private const string OtherDnsName = "mail.example.test";
    private const string ConfigurationString = "ca.example.test\\CONTOSO-ISSUING-CA";
    private const string RevokeCertUrl = AcmeServerHarness.BaseUrl + "/acme/revoke-cert";

    private const string NotRecordedInFull =
        """{"type":"urn:ietf:params:acme:error:serverInternal","detail":"Certification Authority CONTOSO-ISSUING-CA has revoked the certificate, but the ACME Server could not record the revocation in full. The certificate is revoked all the same. An administrator of this ACME Server can see the cause in its Readiness Report and Diagnostic Log.","status":500}""";

    private const string AlreadyRevoked =
        """{"type":"urn:ietf:params:acme:error:alreadyRevoked","detail":"This certificate has already been revoked.","status":400}""";

    private static AcmeServerHarness Harness(params IInterceptor[] interceptors)
    {
        AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer"));

        foreach (IInterceptor interceptor in interceptors)
        {
            harness.WithDatabaseInterceptor(interceptor);
        }

        return harness;
    }

    private static string Payload(X509Certificate2 certificate, int reason) =>
        $$"""{"certificate":"{{Base64Url.EncodeToString(certificate.RawData)}}","reason":{{reason}}}""";

    private static async Task<IssuanceRecord> RecordOfAsync(AcmeServerHarness harness, X509Certificate2 certificate)
    {
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();
        IssuanceRecord? record = await scope.ServiceProvider
            .GetRequiredService<IssuanceRecordStore>()
            .FindByCertificateThumbprintAsync(IssuedCertificate.ThumbprintOf(certificate), TestContext.Current.CancellationToken);

        return Assert.IsType<IssuanceRecord>(record);
    }

    /// <summary>
    /// The owner orders and obtains a certificate for the names, and the controller proves control
    /// of the same names. Returns the certificate and the URLs of the owner's Authorizations.
    /// </summary>
    private static async Task<(X509Certificate2 Certificate, IReadOnlyList<string> OwnerAuthorizations)> OwnedAndControlledAsync(
        AcmeServerHarness harness,
        AcmeTestClient owner,
        AcmeTestClient controller,
        params string[] names)
    {
        using ECDsa key = CertificateSigningRequests.NewKey();
        await owner.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await owner.MakeReadyAsync(harness, TestContext.Current.CancellationToken, [.. names.Select(name => ("dns", name))]);
        await owner.FinalizeAsync(order, CertificateSigningRequests.WithoutSubject(key, names), TestContext.Current.CancellationToken);
        await controller.RegisterAsync(TestContext.Current.CancellationToken);
        await controller.MakeReadyAsync(harness, TestContext.Current.CancellationToken, [.. names.Select(name => ("dns", name))]);

        return (harness.CertificationAuthorityClient.Issued.Single(), RawJson.Strings(order.Body, "authorizations"));
    }

    [Fact]
    public async Task When_the_mark_cannot_be_written_the_revocation_is_audited_and_the_client_is_told_the_certificate_is_revoked()
    {
        // The database drops the connection once the CA has revoked. The client is not told to
        // try again as if nothing had happened, and the operator still gets the Audit Event.
        RevocationMarkFailure failure = new();
        using AcmeServerHarness harness = Harness(failure).WithSetting("Logging:LogLevel:Default", "Information");
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await client.ObtainCertificateAsync(harness, key, TestContext.Current.CancellationToken, DnsName);
        harness.CertificationAuthorityClient.AfterNextRevocation = failure.Arm;

        AcmeResponse revoked = await client.PostAsync(RevokeCertUrl, Payload(certificate, reason: 1), TestContext.Current.CancellationToken);

        Assert.True(failure.Thrown);
        Assert.Equal(HttpStatusCode.InternalServerError, revoked.StatusCode);
        Assert.Equal(NotRecordedInFull, revoked.Body);
        // The failed write was logged where it happened; the answer adds no second line.
        Assert.DoesNotContain(harness.Log.Entries, entry => entry.Message.Contains("was answered 500", StringComparison.Ordinal));
        Assert.Equal([(ConfigurationString, certificate.SerialNumber, RevocationReason.KeyCompromise)], harness.CertificationAuthorityClient.Revocations);
        AuditEvent audited = harness.AuditSink.One(AuditEvents.CertificateRevoked);
        Assert.Equal(certificate.SerialNumber, audited.Field(AuditFieldNames.CertificateSerialNumber));
        Assert.Equal(CertificateRevocation.RevokedByOrderingAccount, audited.Field(AuditFieldNames.RevokedBy));
        Assert.False((await RecordOfAsync(harness, certificate)).IsRevoked);

        LogCaptureEntry logged = Assert.Single(harness.Log.Entries, entry => entry.Message.Contains("could not be marked revoked", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Error, logged.Level);
        Assert.Contains(certificate.SerialNumber, logged.Message, StringComparison.Ordinal);
        Assert.Contains(RevocationMarkFailure.Message, logged.Exception, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_request_sent_again_after_a_lost_mark_asks_the_CA_again_and_marks_the_record()
    {
        // Whether the CA's answer to a repeat counts as success is a lab question; with a CA that
        // accepts it, the record heals.
        RevocationMarkFailure failure = new();
        using AcmeServerHarness harness = Harness(failure);
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await client.ObtainCertificateAsync(harness, key, TestContext.Current.CancellationToken, DnsName);
        harness.CertificationAuthorityClient.AfterNextRevocation = failure.Arm;
        await client.PostAsync(RevokeCertUrl, Payload(certificate, reason: 1), TestContext.Current.CancellationToken);

        AcmeResponse retried = await client.PostAsync(RevokeCertUrl, Payload(certificate, reason: 1), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, retried.StatusCode);
        Assert.Equal(2, harness.CertificationAuthorityClient.Revocations.Count);
        Assert.Equal(2, harness.AuditSink.Of(AuditEvents.CertificateRevoked).Count);
        IssuanceRecord record = await RecordOfAsync(harness, certificate);
        Assert.True(record.IsRevoked);
        Assert.Equal(RevocationReason.KeyCompromise, record.RevocationReason);
    }

    [Fact]
    public async Task Of_two_requests_that_both_reach_the_CA_the_first_to_mark_the_record_is_the_revocation_and_the_other_is_alreadyRevoked()
    {
        // Both read the record unrevoked and both ask the CA. The one that marks first stands with
        // its reason; the other is told the certificate is already revoked, and is not audited a
        // second time.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient owner = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await owner.ObtainCertificateAsync(harness, key, TestContext.Current.CancellationToken, DnsName);
        using AcmeTestClient holder = new(harness, AcmeSigningKey.FromEcdsa(key));
        AcmeResponse? first = null;
        harness.CertificationAuthorityClient.AfterNextRevocation = async () =>
            first = await holder.PostAsync(RevokeCertUrl, Payload(certificate, reason: 4), TestContext.Current.CancellationToken);

        AcmeResponse second = await owner.PostAsync(RevokeCertUrl, Payload(certificate, reason: 1), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, first?.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, second.StatusCode);
        Assert.Equal(AlreadyRevoked, second.Body);
        Assert.Equal(
            [
                (ConfigurationString, certificate.SerialNumber, RevocationReason.KeyCompromise),
                (ConfigurationString, certificate.SerialNumber, RevocationReason.Superseded),
            ],
            harness.CertificationAuthorityClient.Revocations);
        AuditEvent audited = harness.AuditSink.One(AuditEvents.CertificateRevoked);
        Assert.Equal(CertificateRevocation.RevokedByCertificateKey, audited.Field(AuditFieldNames.RevokedBy));
        IssuanceRecord record = await RecordOfAsync(harness, certificate);
        Assert.Equal(RevocationReason.Superseded, record.RevocationReason);

        LogCaptureEntry logged = Assert.Single(harness.Log.Entries, entry => entry.Message.Contains("had marked its Issuance Record revoked first", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Warning, logged.Level);
        Assert.Contains(certificate.SerialNumber, logged.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_Authorization_its_owner_changes_meanwhile_keeps_that_change_and_neither_the_mark_nor_the_others_are_lost()
    {
        // The owner deactivates one of its Authorizations between the third party's lookup and its
        // save. The record is already marked, the other Authorization is revoked all the same, and
        // the one changed meanwhile is what its owner made it.
        ConcurrentAuthorizationChange change = new();
        using AcmeServerHarness harness = Harness(change);
        change.Harness = harness;
        using AcmeTestClient owner = new(harness);
        using AcmeTestClient controller = new(harness);
        (X509Certificate2 certificate, IReadOnlyList<string> authorizations) =
            await OwnedAndControlledAsync(harness, owner, controller, DnsName, OtherDnsName);
        change.Armed = true;

        AcmeResponse revoked = await controller.PostAsync(RevokeCertUrl, Payload(certificate, reason: 5), TestContext.Current.CancellationToken);

        Assert.NotNull(change.Changed);
        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
        Assert.True((await RecordOfAsync(harness, certificate)).IsRevoked);
        Assert.Equal(CertificateRevocation.RevokedByAuthorizedAccount, harness.AuditSink.One(AuditEvents.CertificateRevoked).Field(AuditFieldNames.RevokedBy));
        List<string> statuses = [];

        foreach (string authorization in authorizations)
        {
            AcmeResponse shown = await owner.PostAsync(authorization, "", TestContext.Current.CancellationToken);
            statuses.Add(RawJson.Text(shown.Body, "status"));
            Assert.Equal(
                authorization.EndsWith("/" + change.Changed, StringComparison.Ordinal) ? "deactivated" : "revoked",
                RawJson.Text(shown.Body, "status"));
        }

        Assert.Equal(["deactivated", "revoked"], statuses.Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task When_the_Authorizations_cannot_be_read_after_the_mark_the_revocation_is_still_audited_and_the_record_marked()
    {
        AuthorizationLookupFailure failure = new();
        using AcmeServerHarness harness = Harness(failure);
        using AcmeTestClient owner = new(harness);
        using AcmeTestClient controller = new(harness);
        (X509Certificate2 certificate, IReadOnlyList<string> authorizations) =
            await OwnedAndControlledAsync(harness, owner, controller, DnsName);
        harness.CertificationAuthorityClient.AfterNextRevocation = () =>
        {
            failure.Armed = true;

            return Task.CompletedTask;
        };

        AcmeResponse revoked = await controller.PostAsync(RevokeCertUrl, Payload(certificate, reason: 5), TestContext.Current.CancellationToken);

        Assert.True(failure.Thrown);
        Assert.Equal(HttpStatusCode.InternalServerError, revoked.StatusCode);
        Assert.Equal(NotRecordedInFull, revoked.Body);
        Assert.True((await RecordOfAsync(harness, certificate)).IsRevoked);
        Assert.Equal(certificate.SerialNumber, harness.AuditSink.One(AuditEvents.CertificateRevoked).Field(AuditFieldNames.CertificateSerialNumber));
        AcmeResponse shown = await owner.PostAsync(authorizations.Single(), "", TestContext.Current.CancellationToken);
        Assert.Equal("valid", RawJson.Text(shown.Body, "status"));

        LogCaptureEntry logged = Assert.Single(harness.Log.Entries, entry => entry.Message.Contains("could not be revoked", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Error, logged.Level);
        Assert.Contains(certificate.SerialNumber, logged.Message, StringComparison.Ordinal);
        Assert.Contains(owner.AccountId!, logged.Message, StringComparison.Ordinal);
        Assert.Contains(AuthorizationLookupFailure.Message, logged.Exception, StringComparison.Ordinal);
    }

    /// <summary>
    /// Once armed, throws from the first statement that writes an Issuance Record's revocation, what a
    /// dropped connection throws: on whichever database the suite runs against, and whether the
    /// statement is a save or an update of its own. Armed once the CA has revoked, so that nothing
    /// before it (on SQL Server, the batch that inserts the record names the column too) is failed.
    /// </summary>
    private sealed class RevocationMarkFailure : DbCommandInterceptor
    {
        public const string Message = "A transport-level error has occurred when sending the request to the server.";

        private bool _armed;

        public bool Thrown { get; private set; }

        public override ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default)
        {
            Fail(command);

            return ValueTask.FromResult(result);
        }

        public override ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default)
        {
            Fail(command);

            return ValueTask.FromResult(result);
        }

        public Task Arm()
        {
            _armed = true;

            return Task.CompletedTask;
        }

        private void Fail(DbCommand command)
        {
            if (_armed
                && !Thrown
                && command.CommandText.Contains("UPDATE", StringComparison.Ordinal)
                && command.CommandText.Contains("IssuanceRecords", StringComparison.Ordinal)
                && command.CommandText.Contains("RevokedAtUtc", StringComparison.Ordinal))
            {
                Thrown = true;

                throw new InvalidOperationException(Message);
            }
        }
    }

    /// <summary>Once armed, throws from the next query of the Authorizations, the database gone for a moment.</summary>
    private sealed class AuthorizationLookupFailure : DbCommandInterceptor
    {
        public const string Message = "A network-related or instance-specific error occurred while establishing a connection to SQL Server.";

        public bool Armed { get; set; }

        public bool Thrown { get; private set; }

        public override ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default)
        {
            if (Armed && !Thrown && command.CommandText.Contains("Authorizations", StringComparison.Ordinal))
            {
                Thrown = true;

                throw new InvalidOperationException(Message);
            }

            return ValueTask.FromResult(result);
        }
    }

    /// <summary>
    /// Once armed, deactivates the first Authorization a save is about to revoke, on a context of
    /// its own and before that save reaches the database: the owner of the Authorization getting
    /// there first.
    /// </summary>
    private sealed class ConcurrentAuthorizationChange : SaveChangesInterceptor
    {
        public AcmeServerHarness? Harness { get; set; }

        public bool Armed { get; set; }

        /// <summary>The identifier of the Authorization changed meanwhile, once it has been.</summary>
        public string? Changed { get; private set; }

        public override async ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default)
        {
            Authorization? revoking = eventData.Context!.ChangeTracker
                .Entries<Authorization>()
                .Where(entry => entry.State is EntityState.Modified && entry.Entity.Status is AuthorizationStatus.Revoked)
                .Select(entry => entry.Entity)
                .FirstOrDefault();

            if (!Armed || Changed is not null || revoking is null)
            {
                return result;
            }

            Changed = revoking.Id;
            await using AsyncServiceScope scope = Harness!.Services.CreateAsyncScope();
            AcmeDbContext database = scope.ServiceProvider.GetRequiredService<AcmeDbContext>();
            Authorization stored = await database.Authorizations.SingleAsync(authorization => authorization.Id == revoking.Id, cancellationToken);
            stored.Deactivate();
            await database.SaveChangesAsync(cancellationToken);

            return result;
        }
    }
}
