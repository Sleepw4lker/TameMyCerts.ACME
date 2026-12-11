using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Server.Administration;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Administration;

/// <summary>
/// A Servable Certificate Template that no longer accepts the keys unexpired certificates issued from
/// it hold (ADR 0012): read from the Issuance Records once per discovery view, so it is known after a
/// restart and for a change made while the ACME Server was stopped. The Readiness Report's
/// <c>TemplateNoLongerAcceptsIssuedKeys</c> warning and Admin Events 6114 and 6115 come from the
/// same judgement.
/// </summary>
public sealed class IssuedKeysTests
{
    private const string CertificationAuthority = "CONTOSO-ISSUING-CA";
    private const string TemplateName = "AcmeWebServer";
    private const string RsaKey = "1.2.840.113549.1.1.1";
    private const string AccountA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private const string AccountB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    private const string AccountC = "cccccccccccccccccccccccccccccccc";
    private const string AccountD = "dddddddddddddddddddddddddddddddd";

    private static readonly DateTime s_start = new(2026, 3, 1, 12, 0, 0, DateTimeKind.Utc);

    /// <summary>An RSA template whose minimum key size was raised in place to 3072 bits.</summary>
    private static CertificateTemplateSpec Tightened(string name = TemplateName) =>
        new CertificateTemplateSpec(name).ForRsa() with { MinimumKeySize = 3072 };

    private static AcmeServerHarness Harness(params CertificateTemplateSpec[] templates) =>
        new AcmeServerHarness().WithCertificationAuthority(CertificationAuthority, templates);

    /// <summary>Writes the Issuance Record of a certificate issued at the start and expiring <paramref name="days"/> later.</summary>
    private static async Task IssueAsync(
        AcmeServerHarness harness,
        string serial,
        string accountId,
        string keyAlgorithmOid,
        int rsaKeySize,
        int days = 90,
        string template = TemplateName,
        bool revoked = false,
        bool replaced = false)
    {
        Identifier[] identifiers = [new(IdentifierType.Dns, $"{serial}.example.test")];

        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();
        AcmeDbContext database = scope.ServiceProvider.GetRequiredService<AcmeDbContext>();
        IssuanceRecord record = new()
        {
            Id = Hash("id", serial)[..32],
            OrderId = Hash("order", serial)[..32],
            AccountId = accountId,
            Identifiers = Identifier.Join(identifiers),
            IdentifierSetHash = Identifier.SetHash(identifiers),
            CertificationAuthorityName = CertificationAuthority,
            CertificateTemplateName = template,
            CertificateTemplateOid = TestOids.For(template),
            TemplateRevision = 100,
            TemplateOverlapPeriod = TimeSpan.FromDays(30),
            RenewalWindowOpensAtUtc = s_start.AddDays(days - 30),
            KeyAlgorithmOid = keyAlgorithmOid,
            RsaKeySize = rsaKeySize,
            RequestedExtendedKeyUsages = "",
            ProfileNamed = false,
            ConfigurationString = AcmeServerHarness.ConfigurationStringOf(CertificationAuthority),
            RequestId = 1,
            SerialNumber = serial,
            IssuerKeyIdentifier = Hash("issuer", CertificationAuthority)[..40],
            CertificateThumbprint = Hash("certificate", serial),
            CsrHash = Hash("csr", serial).ToLowerInvariant(),
            IssuedAtUtc = s_start,
            NotAfterUtc = s_start.AddDays(days),
        };

        if (revoked)
        {
            record.Revoke(RevocationReason.Superseded, s_start);
        }

        if (replaced)
        {
            record.MarkReplaced(s_start);
        }

        database.IssuanceRecords.Add(record);
        await database.SaveChangesAsync(TestContext.Current.CancellationToken);
    }

    private static string Hash(string kind, string value) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(kind + "-" + value)));

    /// <summary>Lets the clock run on, refreshes the directory, and judges the view it put in place.</summary>
    private static async Task MeasureAsync(AcmeServerHarness harness, TimeSpan? after = null)
    {
        harness.Clock.Advance(after ?? TimeSpan.FromMinutes(5));
        await harness.RunDiscoveryCycleAsync(TestContext.Current.CancellationToken);
        BackgroundCycleReport report = await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        Assert.True(report.Succeeded, string.Join("; ", report.Outcomes.Where(outcome => !outcome.Succeeded).Select(outcome => outcome.Name)));
    }

    private static async Task<string> ReadinessAsync(AcmeServerHarness harness) =>
        (await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken)).Body;

    [Fact]
    public async Task A_template_already_tightened_at_the_first_view_is_written_with_its_keys_certificates_and_Accounts()
    {
        // The change was made while the ACME Server was stopped: the first view it reads already
        // refuses the RSA 2048 and 1024 keys the records hold. Revoked, replaced and expired
        // certificates, accepted keys and other templates' certificates are not counted.
        using AcmeServerHarness harness = Harness(Tightened(), new CertificateTemplateSpec("AcmeOther").ForRsa() with { ExtendedKeyUsages = [CertificateTemplateSpec.ClientAuthentication] });
        await IssueAsync(harness, "01", AccountB, RsaKey, 2048);
        await IssueAsync(harness, "02", AccountA, RsaKey, 2048);
        await IssueAsync(harness, "03", AccountB, RsaKey, 1024);
        await IssueAsync(harness, "04", AccountD, RsaKey, 4096);
        await IssueAsync(harness, "05", AccountC, RsaKey, 2048, revoked: true);
        await IssueAsync(harness, "06", AccountC, RsaKey, 2048, replaced: true);
        await IssueAsync(harness, "07", AccountC, RsaKey, 2048, days: 0);
        await IssueAsync(harness, "08", AccountC, RsaKey, 2048, template: "AcmeOther");
        await IssueAsync(harness, "09", AccountD, RsaKey, 3072, template: "AcmeOther");

        await MeasureAsync(harness);

        AdminEvent refused = Assert.Single(harness.AdminEventSink.Of(AdminEvents.TemplateNoLongerAcceptsIssuedKeys));
        Assert.Equal("TemplateNoLongerAcceptsIssuedKeys/AcmeWebServer", refused.Condition);
        Assert.Equal(TemplateName, refused.Field(AdminFieldNames.CertificateTemplate));
        Assert.Equal("RSA keys of 1024 bits or RSA keys of 2048 bits", refused.Field(AdminFieldNames.Keys));
        Assert.Equal("3", refused.Field(AdminFieldNames.CertificateCount));
        Assert.Equal("2", refused.Field(AdminFieldNames.Accounts));
        Assert.Equal($"{AccountA} {AccountB}", refused.Field(AdminFieldNames.SampleIds));
        Assert.Equal("2026-03-01T12:05:00Z", refused.Field(AdminFieldNames.Since));

        Assert.Contains(
            "{\"warning\":\"TemplateNoLongerAcceptsIssuedKeys\",\"detail\":\"Certificate Template 'AcmeWebServer' no longer accepts " +
            "RSA keys of 1024 bits or RSA keys of 2048 bits, and 3 unexpired certificates issued from it to 2 Accounts hold such a key.",
            await ReadinessAsync(harness));
    }

    [Fact]
    public async Task The_condition_is_written_once_per_view_judged_and_clears_when_the_template_accepts_the_keys_again()
    {
        using AcmeServerHarness harness = Harness(Tightened());
        await IssueAsync(harness, "01", AccountA, RsaKey, 2048);

        await MeasureAsync(harness);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        await MeasureAsync(harness);

        AdminEvent refused = Assert.Single(harness.AdminEventSink.Of(AdminEvents.TemplateNoLongerAcceptsIssuedKeys));
        Assert.Contains("1 unexpired certificate issued from it to 1 Account holds such a key.", await ReadinessAsync(harness));

        harness.ActiveDirectory.Replace(new CertificateTemplateSpec(TemplateName).ForRsa());
        await MeasureAsync(harness);

        AdminEvent accepted = Assert.Single(harness.AdminEventSink.Of(AdminEvents.TemplateAcceptsIssuedKeys));
        Assert.Equal(refused.Condition, accepted.Condition);
        Assert.Equal(refused.Field(AdminFieldNames.Since), accepted.Field(AdminFieldNames.Since));
        Assert.Equal(TemplateName, accepted.Field(AdminFieldNames.CertificateTemplate));
        Assert.DoesNotContain("TemplateNoLongerAcceptsIssuedKeys", await ReadinessAsync(harness));
    }

    [Fact]
    public async Task The_condition_clears_once_the_last_certificate_holding_a_refused_key_expires()
    {
        using AcmeServerHarness harness = Harness(Tightened());
        await IssueAsync(harness, "01", AccountA, RsaKey, 2048, days: 1);

        await MeasureAsync(harness);
        Assert.Single(harness.AdminEventSink.Of(AdminEvents.TemplateNoLongerAcceptsIssuedKeys));

        await MeasureAsync(harness, TimeSpan.FromDays(1));

        Assert.Single(harness.AdminEventSink.Of(AdminEvents.TemplateAcceptsIssuedKeys));
        Assert.DoesNotContain("TemplateNoLongerAcceptsIssuedKeys", await ReadinessAsync(harness));
    }

    [Fact]
    public async Task A_template_tightened_with_no_certificate_holding_the_old_keys_raises_nothing()
    {
        // The selection table alone used to say the template was chosen for RSA 2048 keys before;
        // with no certificate holding one, no client is refused.
        using AcmeServerHarness harness = Harness(new CertificateTemplateSpec(TemplateName).ForRsa());
        await MeasureAsync(harness);

        harness.ActiveDirectory.Replace(Tightened());
        await MeasureAsync(harness);

        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.TemplateNoLongerAcceptsIssuedKeys));
        Assert.DoesNotContain("TemplateNoLongerAcceptsIssuedKeys", await ReadinessAsync(harness));
    }

    [Fact]
    public async Task Nothing_is_judged_before_the_first_view()
    {
        using AcmeServerHarness harness = Harness(Tightened());
        harness.ActiveDirectory.Failure = new InvalidOperationException("The LDAP server is unavailable.");
        await IssueAsync(harness, "01", AccountA, RsaKey, 2048);

        await MeasureAsync(harness);

        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.TemplateNoLongerAcceptsIssuedKeys));
    }

    [Fact]
    public void A_template_found_is_dated_by_the_judgement_that_found_it_not_by_when_the_finding_is_reported()
    {
        // The work unit reads the clock before it asks the Issuance Records, which a busy database
        // answers late: the condition began when the judgement was made.
        using AcmeServerHarness harness = Harness(Tightened());
        IssuedKeysMonitor monitor = harness.Services.GetRequiredService<IssuedKeysMonitor>();
        DateTimeOffset judgedAt = harness.Clock.GetUtcNow();
        harness.Clock.Advance(TimeSpan.FromMinutes(1));
        RefusedIssuedKeys refused = new(Template(), [new KeyShape(KeyAlgorithm.Rsa, RsaKey, 2048)], 1);

        monitor.Judged(judgedAt, [new IssuedKeysFinding(refused, [AccountA])], judgedAt, "correlation");

        AdminEvent written = Assert.Single(harness.AdminEventSink.Of(AdminEvents.TemplateNoLongerAcceptsIssuedKeys));
        Assert.Equal(EventFieldValues.Timestamp(judgedAt.UtcDateTime), written.Field(AdminFieldNames.Since));
    }

    private static CertificateTemplate Template() => new(
        TemplateName,
        TestOids.For(TemplateName),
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
        Key: new TemplateKeyRequirement("RSA", KeyAlgorithm.Rsa, 3072, VerifiableOnThisHost: true),
        RequestAgentSignature: RequestAgentSignatureRequirement.None,
        SupersededTemplates: new HashSet<string>());
}
