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
/// Which Certification Authorities serve a Profile is written to the Diagnostic Log for every
/// Servable Profile at startup and afterwards only when that set changes.
/// </summary>
public sealed class ProfilePublisherLoggingTests
{
    private const string FirstCa = "CONTOSO-ISSUING-CA";
    private const string SecondCa = "CONTOSO-SECOND-CA";
    private const string Template = "AcmeWebServer";

    private readonly FakeActiveDirectoryReader _directory = new();
    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(2026, 3, 1, 12, 0, 0, TimeSpan.Zero));
    private readonly RecordingLogger<DiscoveredCertificationAuthorityCatalog> _log = new();
    private readonly DiscoveredCertificationAuthorityCatalog _catalog;

    public ProfilePublisherLoggingTests()
    {
        _catalog = new DiscoveredCertificationAuthorityCatalog(
            _directory,
            new FakeEnrollmentIdentityToken(),
            new FakeRequestAgentCertificateStore(),
            new FakeKeyAlgorithmSupport(),
            new CertificationAuthorityReachabilityMonitor(new FakeAuditSink(), new CorrelationContext(NullLogger<CorrelationContext>.Instance), NullLogger<CertificationAuthorityReachabilityMonitor>.Instance, TimeProvider.System),
            _clock,
            new FakeAuditSink(),
            new CorrelationContext(NullLogger<CorrelationContext>.Instance),
            _log);
    }

    private void Publish(string certificationAuthority, params string[] templates) =>
        _directory.EnrollmentServices.Add(new EnrollmentServiceEntry(certificationAuthority, templates, Sddl.GrantingEnrollToAuthenticatedUsers()));

    private void Hold(string name) =>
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
            MinimumKeySize: 2048,
            SupersededTemplates: []));

    private async Task RefreshAsync(int times = 1)
    {
        for (int index = 0; index < times; index++)
        {
            await _catalog.RefreshAsync(TestContext.Current.CancellationToken);
        }
    }

    private List<string> Lines() =>
        [.. _log.Entries.Where(entry => entry.Level == LogLevel.Information && entry.Message.Contains("is served by")).Select(entry => entry.Message)];

    [Fact]
    public async Task Every_Servable_Profile_names_its_Certification_Authorities_at_startup()
    {
        Publish(FirstCa, Template);
        Publish(SecondCa, Template);
        Hold(Template);

        await RefreshAsync();

        Assert.Equal(
            [$"Profile \"{Template}\" is served by Certification Authorities \"{FirstCa}\", \"{SecondCa}\"."],
            Lines());
    }

    [Fact]
    public async Task A_refresh_that_changes_nothing_writes_nothing_more()
    {
        Publish(FirstCa, Template);
        Hold(Template);

        await RefreshAsync(times: 3);

        Assert.Single(Lines());
    }

    [Fact]
    public async Task A_changed_set_of_Certification_Authorities_is_written_again()
    {
        Publish(FirstCa, Template);
        Hold(Template);
        await RefreshAsync();

        Publish(SecondCa, Template);
        await RefreshAsync(times: 2);

        Assert.Equal(2, Lines().Count);
        Assert.Equal($"Profile \"{Template}\" is served by Certification Authorities \"{FirstCa}\", \"{SecondCa}\".", Lines()[1]);
    }

    [Fact]
    public async Task A_template_that_becomes_Servable_is_written()
    {
        Publish(FirstCa, Template);
        await RefreshAsync();
        Assert.Empty(Lines());

        Hold(Template);
        await RefreshAsync();

        Assert.Equal([$"Profile \"{Template}\" is served by Certification Authorities \"{FirstCa}\"."], Lines());
    }

    [Fact]
    public async Task A_Profile_that_stops_being_Servable_writes_nothing()
    {
        Publish(FirstCa, Template);
        Hold(Template);
        await RefreshAsync();

        _directory.CertificateTemplates.Clear();
        await RefreshAsync();

        Assert.Single(Lines());
    }

    [Fact]
    public async Task A_refresh_that_could_not_read_the_directory_writes_nothing()
    {
        Publish(FirstCa, Template);
        Hold(Template);
        await RefreshAsync();

        _directory.Failure = new InvalidOperationException("The server is down.");
        await RefreshAsync();
        _directory.Failure = null;
        await RefreshAsync();

        Assert.Single(Lines());
    }
}
