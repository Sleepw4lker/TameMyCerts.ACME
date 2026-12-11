using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.DirectoryServices.Discovery;
using TameMyCerts.Acme.DirectoryServices.Ports;
using TameMyCerts.Acme.DirectoryServices.Tests.Fakes;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Directory;

namespace TameMyCerts.Acme.DirectoryServices.Tests.Discovery;

/// <summary>
/// A Certificate Template whose <c>pKIExpirationPeriod</c> is missing or cannot be decoded is still
/// discovered; the Diagnostic Log records at Debug level that its Profile page leaves the period out.
/// </summary>
public sealed class ValidityPeriodLoggingTests
{
    private const string CertificationAuthority = "CONTOSO-ISSUING-CA";
    private const string Template = "AcmeWebServer";

    private readonly FakeActiveDirectoryReader _directory = new();
    private readonly RecordingLogger<DiscoveredCertificationAuthorityCatalog> _log = new();
    private readonly DiscoveredCertificationAuthorityCatalog _catalog;

    public ValidityPeriodLoggingTests()
    {
        _catalog = new DiscoveredCertificationAuthorityCatalog(
            _directory,
            new FakeEnrollmentIdentityToken(),
            new FakeRequestAgentCertificateStore(),
            new FakeKeyAlgorithmSupport(),
            new CertificationAuthorityReachabilityMonitor(new FakeAuditSink(), new CorrelationContext(NullLogger<CorrelationContext>.Instance), NullLogger<CertificationAuthorityReachabilityMonitor>.Instance, TimeProvider.System),
            new FakeTimeProvider(new DateTimeOffset(2026, 3, 1, 12, 0, 0, TimeSpan.Zero)),
            new FakeAuditSink(),
            new CorrelationContext(NullLogger<CorrelationContext>.Instance),
            _log);
    }

    private async Task RefreshAsync(byte[]? expirationPeriod)
    {
        _directory.EnrollmentServices.Add(new EnrollmentServiceEntry(CertificationAuthority, [Template], Sddl.GrantingEnrollToAuthenticatedUsers()));
        _directory.CertificateTemplates.Add(new CertificateTemplateEntry(
            Template,
            TestOids.For(Template),
            Template,
            Flags: 0,
            CertificateNameFlags: 0x1,
            EnrollmentFlags: 0,
            Revision: 100,
            OverlapPeriod: null,
            Sddl.GrantingEnrollTo(FakeEnrollmentIdentityToken.Sid),
            SchemaVersion: 4,
            RequestAgentSignatureCount: 0,
            PrivateKeyFlags: 0,
            RequestAgentApplicationPolicies: ["msPKI-Asymmetric-Algorithm`PZPWSTR`RSA`msPKI-Hash-Algorithm`PZPWSTR`SHA1`msPKI-Key-Usage`DWORD`16777215`"],
            RequestAgentIssuancePolicies: [],
            ExtendedKeyUsages: ["1.3.6.1.5.5.7.3.1"],
            MinimumKeySize: 2048,
            SupersededTemplates: [],
            ExpirationPeriod: expirationPeriod));

        await _catalog.RefreshAsync(TestContext.Current.CancellationToken);
    }

    private List<string> Lines() =>
        [.. _log.Entries.Where(entry => entry.Level == LogLevel.Debug && entry.Message.Contains("pKIExpirationPeriod")).Select(entry => entry.Message)];

    [Fact]
    public async Task A_missing_pKIExpirationPeriod_is_recorded_at_Debug_and_the_template_is_still_discovered()
    {
        await RefreshAsync(expirationPeriod: null);

        Assert.Equal(
            [$"Certificate Template {Template} carries no usable pKIExpirationPeriod. Its Profile page leaves the validity period out."],
            Lines());
        Assert.Single(Assert.Single(_catalog.CertificationAuthorities).CertificateTemplates);
    }

    [Fact]
    public async Task A_usable_pKIExpirationPeriod_records_nothing()
    {
        await RefreshAsync(Convert.FromBase64String("AEAepOhl+v8="));

        Assert.Empty(Lines());
    }
}
