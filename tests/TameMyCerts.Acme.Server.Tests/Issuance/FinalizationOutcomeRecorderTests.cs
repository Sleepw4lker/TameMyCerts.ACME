using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Ports;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Administration;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.Issuance;
using TameMyCerts.Acme.Server.Revocation;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Server.Tests.Issuance;

/// <summary>
/// What recording each <see cref="FinalizationOutcome"/> writes: the Diagnostic Log line, by its
/// category and name, the save of the Order, the Audit Events and the Admin Events. Only the place
/// of the Audit Events relative to the save is specified: they follow the save of the state they
/// describe (ADR 0009), except where the record of an issued certificate cannot be saved, whose
/// revocation is audited before that save so that the Audit Event stands should the save fail too.
/// </summary>
public sealed class FinalizationOutcomeRecorderTests : IDisposable
{
    private const string Contoso = "CONTOSO-ISSUING-CA";

    private const string Template = "AcmeWebServer";

    private readonly TestDatabaseConnection _database = TestDatabaseConnection.Open();
    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(2026, 3, 1, 12, 0, 0, TimeSpan.Zero));
    private readonly FakeCertificationAuthorityClient _certificationAuthority = new();
    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly List<string> _timeline = [];
    private readonly List<IssuedCertificate> _issued = [];
    private readonly LoggerFactory _loggers;

    public FinalizationOutcomeRecorderTests()
    {
        _loggers = new LoggerFactory([new TimelineLog(_timeline)]);
        _certificationAuthority.ConfigurationStrings[Contoso] = AcmeServerHarness.ConfigurationStringOf(Contoso);

        using AcmeDbContext context = _database.NewContext();
        _database.CreateSchema(context);
        DateTime now = _clock.GetUtcNow().UtcDateTime;
        Account account = new() { Id = "account-1", Thumbprint = TestHashes.Base64Url("thumbprint-1"), PublicKey = "{}", CreatedAtUtc = now, LastSeenAtUtc = now };
        context.Accounts.Add(account);

        foreach (string orderId in new[] { "order-1", "order-2", "order-3" })
        {
            Order order = new()
            {
                Id = orderId,
                AccountId = account.Id,
                IdentifierSetHash = TestHashes.LowercaseHex(orderId),
                Authorizations =
                [
                    new Authorization
                    {
                        CreatedAtUtc = now,
                        Id = "authorization-" + orderId,
                        AccountId = account.Id,
                        IdentifierType = IdentifierType.Dns,
                        IdentifierValue = "www.example.test",
                        Status = AuthorizationStatus.Valid,
                        ExpiresAtUtc = now + Authorization.ValidLifetime,
                    },
                ],
                CreatedAtUtc = now,
                ExpiresAtUtc = now + Order.Lifetime,
                CertificateTemplateName = Template,
                CertificateTemplateOid = TestOids.For(Template),
            };
            order.BeginSubmission(Request().Hash, Contoso, now);
            context.Orders.Add(order);
        }

        context.SaveChanges();
    }

    public void Dispose()
    {
        _loggers.Dispose();
        _database.Dispose();
        _certificationAuthority.Dispose();
        _key.Dispose();
        _issued.ForEach(issued => issued.Dispose());
    }

    [Theory]
    [InlineData("unreached", new[] { "Save" }, "no order")]
    [InlineData("unreached, busy", new[] { "Save", "OrderFinalization: CertificationAuthoritiesBusy" }, "no order")]
    [InlineData("unsubmitted, every one refused", new[] { "Save", "Audit: CertificationAuthorityDenied" }, "audit after save")]
    [InlineData("unsubmitted, one failed", new[] { "Save" }, "no order")]
    [InlineData("denied by policy", new[] { "OrderFinalization: RequestDenied", "Save", "Audit: CertificationAuthorityDenied" }, "audit after save")]
    [InlineData("denied, never client caused", new[] { "OrderFinalization: RequestDenied", "Admin: CertificationAuthorityDenyingRequests", "Save", "Audit: CertificationAuthorityDenied" }, "audit after save")]
    [InlineData("denied over the signature", new[] { "OrderFinalization: RequestDenied", "OrderFinalization: RequestAgentSignatureRefused", "Admin: RequestAgentSignatureRefused", "Save", "Audit: CertificationAuthorityDenied" }, "audit after save")]
    [InlineData("held pending", new[] { "OrderFinalization: RequestPending", "Admin: CertificationAuthorityHeldRequestPending", "Save", "Audit: RequestHeldPending" }, "audit after save")]
    [InlineData("failed", new[] { "OrderFinalization: RequestFailed", "Admin: CertificationAuthorityFailedRequest", "Save" }, "no order")]
    [InlineData("failed over the signature", new[] { "OrderFinalization: RequestFailed", "Admin: RequestAgentSignatureRefused", "Save" }, "no order")]
    [InlineData("unreadable", new[] { "OrderFinalization: CertificateUnreadable", "Admin: CertificationAuthorityCertificateUnreadable", "Admin: CertificateRequiresManualAction", "Save" }, "no order")]
    [InlineData("mismatch, revoked", new[] { "OrderFinalization: CertificateMismatch", "Save", "Audit: IssuedCertificateVerificationFailed", "Audit: CertificateRevoked" }, "audit after save")]
    [InlineData("mismatch, not revoked", new[] { "OrderFinalization: CertificateMismatch", "OrderFinalization: RevocationFailed", "Admin: CertificateRequiresManualAction", "Save", "Audit: IssuedCertificateVerificationFailed" }, "audit after save")]
    [InlineData("issued", new[] { "OrderFinalization: CertificateIssued", "Audit: CertificateIssued" }, "no order")]
    [InlineData("issued after lost", new[] { "OrderFinalization: IssuedAfterLost", "Audit: CertificateRevoked" }, "no order")]
    [InlineData("issued, not recorded", new[] { "Audit: CertificateRevoked", "Save" }, "audit before save")]
    [InlineData("issued, not recorded, not revoked", new[] { "OrderFinalization: RevocationFailed", "Admin: CertificateRequiresManualAction", "Audit: SubmissionOrphaned", "Save" }, "audit before save")]
    [InlineData("orphaned", new[] { "OrphanedSubmissionWorkUnit: SubmissionOrphaned", "Save", "Audit: SubmissionOrphaned", "Admin: CertificateRequiresManualAction" }, "audit after save")]
    public async Task Each_outcome_writes_its_Diagnostic_Log_line_save_Audit_Events_and_Admin_Events(string outcome, string[] written, string order)
    {
        await using AcmeDbContext context = NewContext();
        (FinalizationOutcomeRecorder recorder, OrderStore orders) = Recorder(context);
        FinalizationOutcome decided = await OutcomeAsync(outcome, context, orders);

        await recorder.RecordAsync(decided, TestContext.Current.CancellationToken);

        Assert.Equal(written.Order(StringComparer.Ordinal), _timeline.Order(StringComparer.Ordinal));

        // ADR 0009: an Audit Event follows the save of the state it describes. When the record of an
        // issued certificate cannot be saved, the revocation's Audit Event is written before the
        // save on purpose, so that it stands even if that save fails as well.
        int save = _timeline.IndexOf("Save");
        IEnumerable<int> audits = _timeline
            .Select((entry, index) => (entry, index))
            .Where(written => written.entry.StartsWith("Audit: ", StringComparison.Ordinal))
            .Select(written => written.index);

        switch (order)
        {
            case "audit after save":
                Assert.All(audits, audit => Assert.True(audit > save, $"{_timeline[audit]} was written before the save"));
                break;
            case "audit before save":
                Assert.All(audits, audit => Assert.True(audit < save, $"{_timeline[audit]} was written after the save"));
                break;
        }
    }

    [Fact]
    public async Task Three_denials_in_a_row_a_client_can_cause_raise_its_condition_and_three_no_client_can_cause_do_not()
    {
        await using AcmeDbContext context = NewContext();
        (FinalizationOutcomeRecorder recorder, OrderStore orders) = Recorder(context);
        Account account = await AccountAsync(context);

        foreach (string orderId in new[] { "order-1", "order-2", "order-3" })
        {
            Order order = await OrderAsync(orders, orderId);
            await recorder.RecordAsync(
                new FinalizationOutcome.Denied(order, account, Request(), order.Identifiers, TemplateOf(), CertificateSubmissionResult.Denied(4711, "Denied by Policy Module", CertificationAuthorityDenialMonitor.EnrollDenied)),
                TestContext.Current.CancellationToken);
        }

        Assert.DoesNotContain("Admin: CertificationAuthorityDenying", _timeline);
        _timeline.Clear();

        await using AcmeDbContext other = NewContext();
        (recorder, orders) = Recorder(other);
        account = await AccountAsync(other);

        foreach (string orderId in new[] { "order-1", "order-2", "order-3" })
        {
            Order order = await OrderAsync(orders, orderId);
            await recorder.RecordAsync(
                new FinalizationOutcome.Denied(order, account, Request(), order.Identifiers, TemplateOf(), CertificateSubmissionResult.Denied(4711, "Denied by Policy Module", lastStatus: 0)),
                TestContext.Current.CancellationToken);
        }

        Assert.Contains("Admin: CertificationAuthorityDenying", _timeline);
    }

    [Fact]
    public async Task An_issuance_clears_the_held_pending_condition_of_its_Certification_Authority_and_template_at_once()
    {
        await using AcmeDbContext context = NewContext();
        (FinalizationOutcomeRecorder recorder, OrderStore orders) = Recorder(context);
        await recorder.RecordAsync(await OutcomeAsync("held pending", context, orders, "order-1"), TestContext.Current.CancellationToken);
        _timeline.Clear();

        await recorder.RecordAsync(await OutcomeAsync("issued", context, orders, "order-2"), TestContext.Current.CancellationToken);

        Assert.Contains("Admin: CertificationAuthorityAnswerCleared", _timeline);
    }

    private AcmeDbContext NewContext()
    {
        DbContextOptionsBuilder<AcmeDbContext> options = new();
        _database.Configure(options);
        options.AddInterceptors(new TimelineSave(_timeline));

        return new AcmeDbContext(options.Options);
    }

    private DbContextOptions<AcmeDbContext> ContextOptions()
    {
        DbContextOptionsBuilder<AcmeDbContext> options = new();
        _database.Configure(options);

        return options.Options;
    }

    private (FinalizationOutcomeRecorder Recorder, OrderStore Orders) Recorder(AcmeDbContext context)
    {
        OrderStore orders = new(context, ContextOptions());
        AdminEventFloodControl floodControl = new(new TimelineAdminEvents(_timeline), _clock, NullLogger<AdminEventFloodControl>.Instance);
        AdminConditionTrackers conditions = new(floodControl, _clock);
        CorrelationContext correlation = new(NullLogger<CorrelationContext>.Instance);

        return (
            new FinalizationOutcomeRecorder(
                orders,
                _certificationAuthority,
                new StaticOptionsMonitor<RevocationOptions>(new() { Enabled = true }),
                _clock,
                new TimelineAudit(_timeline),
                new ManualCertificateActions(floodControl, correlation, _clock),
                new CertificationAuthorityDenialMonitor(conditions, correlation),
                new CertificationAuthorityAnswerMonitor(conditions, correlation),
                new ClientFailureMonitor(conditions, () => 3),
                correlation,
                _loggers.CreateLogger<OrderFinalization>(),
                _loggers.CreateLogger<OrphanedSubmissionWorkUnit>()),
            orders);
    }

    private async Task<FinalizationOutcome> OutcomeAsync(string outcome, AcmeDbContext context, OrderStore orders, string orderId = "order-1")
    {
        Order order = await OrderAsync(orders, orderId);
        Account account = await AccountAsync(context);
        CertificateSigningRequest request = Request();
        IReadOnlySet<Identifier> identifiers = order.Identifiers;
        CertificateTemplate template = TemplateOf();
        string configurationString = _certificationAuthority.ConfigurationStrings[Contoso];

        switch (outcome)
        {
            case "unreached":
                return new FinalizationOutcome.Unreached(order, []);
            case "unreached, busy":
                return new FinalizationOutcome.Unreached(order, [Contoso]);
            case "unsubmitted, every one refused":
                return new FinalizationOutcome.Unsubmitted(order, account, request, identifiers, [], [Contoso + ": refused"], CertificationAuthorityDenialMonitor.EnrollDenied);
            case "unsubmitted, one failed":
                return new FinalizationOutcome.Unsubmitted(order, account, request, identifiers, [Contoso + ": failed"], [], 0);
            case "denied by policy":
                return new FinalizationOutcome.Denied(order, account, request, identifiers, template, CertificateSubmissionResult.Denied(4711, "Denied by Policy Module", lastStatus: 0));
            case "denied, never client caused":
                return new FinalizationOutcome.Denied(order, account, request, identifiers, template, CertificateSubmissionResult.Denied(4711, "Denied", CertificationAuthorityDenialMonitor.EnrollDenied));
            case "denied over the signature":
                return new FinalizationOutcome.Denied(order, account, request, identifiers, template, CertificateSubmissionResult.Denied(4711, "Denied", unchecked((int)0x8009480B)));
            case "held pending":
                return new FinalizationOutcome.HeldPending(order, account, request, identifiers, template, CertificateSubmissionResult.Pending(4711, "Taken Under Submission", lastStatus: 0));
            case "failed":
                return new FinalizationOutcome.Failed(order, template, CertificateSubmissionResult.Failed(4711, "Error", lastStatus: 0));
            case "failed over the signature":
                return new FinalizationOutcome.Failed(order, template, CertificateSubmissionResult.Failed(4711, "Error", unchecked((int)0x8009480B)));
            case "unreadable":
                return new FinalizationOutcome.Unreadable(order, template, CertificateSubmissionResult.Issued(4711, [0x30, 0x00], []), configurationString, new CryptographicException("ASN1 bad tag value met."));
            case "orphaned":
                return new FinalizationOutcome.Orphaned(
                    Assert.Single(await orders.SubmittedBeforeAsync(_clock.GetUtcNow().UtcDateTime.AddSeconds(1), 1, TestContext.Current.CancellationToken)),
                    _clock.GetUtcNow().UtcDateTime);
        }

        CertificateSubmissionResult result = await _certificationAuthority.SubmitAsync(
            new CertificateSubmission(configurationString, Template, request.Bytes),
            TestContext.Current.CancellationToken);
        var issued = IssuedCertificate.Load(result.Certificate!, result.Chain!);
        _issued.Add(issued);
        IssuanceRecord record = NewIssuanceRecord.For(order, template, issued, request, configurationString, result.RequestId, _clock.GetUtcNow().UtcDateTime, TimeSpan.FromDays(7)).Record;

        if (outcome.EndsWith("not revoked", StringComparison.Ordinal))
        {
            _certificationAuthority.RevokeFailure = new InvalidOperationException("The Certification Authority could not be reached.");
        }

        return outcome switch
        {
            "mismatch, revoked" or "mismatch, not revoked" =>
                new FinalizationOutcome.Mismatch(order, account, request, identifiers, configurationString, result, issued, "the names differ"),
            "issued" =>
                new FinalizationOutcome.Issued(order, account, request, identifiers, template, configurationString, result, issued, record, new IssuanceRecordCommit.Recorded(null), "dns-01", RequestOrigin.None),
            "issued after lost" =>
                new FinalizationOutcome.Issued(order, account, request, identifiers, template, configurationString, result, issued, record, new IssuanceRecordCommit.LostToAnotherWriter(), "dns-01", RequestOrigin.None),
            _ =>
                new FinalizationOutcome.Issued(order, account, request, identifiers, template, configurationString, result, issued, record, new IssuanceRecordCommit.NotRecorded(new DbUpdateException("The save failed.")), "dns-01", RequestOrigin.None),
        };
    }

    private static async Task<Order> OrderAsync(OrderStore orders, string orderId) =>
        (await orders.FindByIdAsync(orderId, TestContext.Current.CancellationToken))!;

    private async Task<Account> AccountAsync(AcmeDbContext context) =>
        (await new AccountStore(context, _clock).FindByIdAsync("account-1", TestContext.Current.CancellationToken))!;

    private CertificateSigningRequest Request() =>
        CertificateSigningRequest.Parse(CertificateSigningRequests.WithoutSubject(_key, "www.example.test"), new FakeKeyAlgorithmSupport()).Request!;

    private static CertificateTemplate TemplateOf() => new(
        Template,
        TestOids.For(Template),
        "ACME Web Server",
        EnrollPermitted: true,
        IsOfflineTemplate: true,
        RequiresManagerApproval: false,
        MajorRevision: 3,
        OverlapPeriod: TimeSpan.FromDays(42),
        SchemaVersion: 4,
        UsesLegacyProvider: false,
        IsCertificationAuthorityTemplate: false,
        ExtendedKeyUsages: new HashSet<string> { CertificateTemplateSpec.ServerAuthentication },
        Key: new TemplateKeyRequirement("ECDSA_P256", KeyAlgorithm.EcdsaP256, 256, VerifiableOnThisHost: true),
        RequestAgentSignature: RequestAgentSignatureRequirement.None,
        SupersededTemplates: new HashSet<string>());

    /// <summary>Puts each save of the Order on the timeline as it starts.</summary>
    private sealed class TimelineSave(List<string> timeline) : SaveChangesInterceptor
    {
        public override ValueTask<InterceptionResult<int>> SavingChangesAsync(DbContextEventData eventData, InterceptionResult<int> result, CancellationToken cancellationToken = default)
        {
            timeline.Add("Save");

            return base.SavingChangesAsync(eventData, result, cancellationToken);
        }
    }

    /// <summary>Puts each Audit Event on the timeline by its name.</summary>
    private sealed class TimelineAudit(List<string> timeline) : IAuditSink
    {
        public void Write(AuditEvent auditEvent) => timeline.Add("Audit: " + auditEvent.Name);
    }

    /// <summary>Puts each Admin Event the flood control writes on the timeline by its name.</summary>
    private sealed class TimelineAdminEvents(List<string> timeline) : IAdminEventSink
    {
        public void Write(AdminEvent adminEvent) => timeline.Add("Admin: " + adminEvent.Name);
    }

    /// <summary>Puts each Diagnostic Log line of the issuance classes on the timeline by its category's type and its name.</summary>
    private sealed class TimelineLog(List<string> timeline) : ILoggerProvider
    {
        private const string Issuance = "TameMyCerts.Acme.Server.Issuance.";

        public ILogger CreateLogger(string categoryName) => new Logger(timeline, categoryName);

        public void Dispose()
        {
        }

        private sealed class Logger(List<string> timeline, string category) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state)
                where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            {
                if (category.StartsWith(Issuance, StringComparison.Ordinal))
                {
                    timeline.Add(category[Issuance.Length..] + ": " + eventId.Name);
                }
            }
        }
    }
}
