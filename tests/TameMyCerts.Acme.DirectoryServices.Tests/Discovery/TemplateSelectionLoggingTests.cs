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
/// Where requests that name no Profile land is recomputed whenever the view refreshes, and the
/// Diagnostic Log hears of it only when a cell's outcome differs.
/// </summary>
public sealed class TemplateSelectionLoggingTests
{
    private const string CertificationAuthority = "CONTOSO-ISSUING-CA";

    private readonly FakeActiveDirectoryReader _directory = new();
    private readonly RecordingLogger<DiscoveredCertificationAuthorityCatalog> _log = new();
    private readonly DiscoveredCertificationAuthorityCatalog _catalog;

    public TemplateSelectionLoggingTests()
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

    private void Publish(string name, int minimumKeySize)
    {
        _directory.CertificateTemplates.Add(new CertificateTemplateEntry(
            name,
            TestOids.For(name),
            name,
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
            MinimumKeySize: minimumKeySize,
            SupersededTemplates: []));

        _directory.EnrollmentServices.Clear();
        _directory.EnrollmentServices.Add(new EnrollmentServiceEntry(
            CertificationAuthority,
            [.. _directory.CertificateTemplates.Select(template => template.CommonName)],
            Sddl.GrantingEnrollToAuthenticatedUsers()));
    }

    private Task RefreshAsync() => _catalog.RefreshAsync(TestContext.Current.CancellationToken);

    private List<string> Lines() =>
        [.. _log.Entries.Where(entry => entry.Level == LogLevel.Information && entry.Message.Contains("land has changed")).Select(entry => entry.Message)];

    [Fact]
    public async Task The_first_view_writes_nothing_and_a_refresh_that_changes_no_cell_writes_nothing_more()
    {
        Publish("Web2048", 2048);

        await RefreshAsync();
        await RefreshAsync();

        Assert.Empty(Lines());
    }

    [Fact]
    public async Task A_refresh_that_changes_a_cell_writes_the_old_and_the_new_outcome_once()
    {
        Publish("Web2048", 2048);
        await RefreshAsync();

        Publish("Web3072", 3072);
        await RefreshAsync();
        await RefreshAsync();

        string line = Assert.Single(Lines());

        Assert.Contains("no usages or Server Authentication with RSA keys of at least 3072 bits: not listed -> refused: ambiguous (Web2048 = Web3072)", line);
        Assert.Contains("no usages or Server Authentication with RSA keys of at least 2048 bits: 'Web2048' -> not listed", line);

        // Every changed cell is in the one line, each set apart from the next.
        Assert.StartsWith("Where clients that name no profile land has changed: no usages or Server Authentication with RSA keys of 2048 to 3071 bits: not listed -> 'Web2048'; no usages", line);
    }

    [Fact]
    public async Task The_table_is_the_one_of_the_view_in_place()
    {
        Publish("Web2048", 2048);
        await RefreshAsync();

        Assert.Equal(
            ["Web2048"],
            new ProfileCatalog(_catalog).SelectionTable.Entries.SelectMany(entry => entry.CertificateTemplates).Distinct());
    }
}
