using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.DirectoryServices.Discovery;
using TameMyCerts.Acme.DirectoryServices.Ports;
using TameMyCerts.Acme.DirectoryServices.Tests.Fakes;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Directory;

namespace TameMyCerts.Acme.DirectoryServices.Tests.Discovery;

/// <summary>
/// Discovery reads the OID container through the port, and the entries flagged as application
/// policies name the extended key usages no built-in table knows, by their display name.
/// </summary>
public sealed class ApplicationPolicyNamesTests
{
    private const int TemplateOid = 1;
    private const int IssuancePolicy = 2;
    private const int ApplicationPolicy = 3;

    private readonly FakeActiveDirectoryReader _directory = new();
    private readonly DiscoveredCertificationAuthorityCatalog _catalog;

    public ApplicationPolicyNamesTests()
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
            NullLogger<DiscoveredCertificationAuthorityCatalog>.Instance);
    }

    private Task RefreshAsync() => _catalog.RefreshAsync(TestContext.Current.CancellationToken);

    [Fact]
    public void Before_the_first_read_only_the_built_in_names_are_known()
    {
        Assert.Equal("Server Authentication", _catalog.ExtendedKeyUsageNames.Resolve("1.3.6.1.5.5.7.3.1").Name);
        Assert.Null(_catalog.ExtendedKeyUsageNames.Resolve("1.3.6.1.4.1.99999.1").Name);
    }

    [Fact]
    public async Task An_application_policy_goes_by_its_display_name_next_to_the_built_in_ones()
    {
        _directory.EnterpriseOids.Add(new EnterpriseOidEntry("1.3.6.1.4.1.99999.1", "Contoso Badge Reader", ApplicationPolicy));

        await RefreshAsync();

        Assert.Equal("Contoso Badge Reader", _catalog.ExtendedKeyUsageNames.Resolve("1.3.6.1.4.1.99999.1").Name);
        Assert.Equal("Server Authentication", _catalog.ExtendedKeyUsageNames.Resolve("1.3.6.1.5.5.7.3.1").Name);
    }

    [Fact]
    public async Task Only_the_entries_flagged_as_application_policies_name_a_usage()
    {
        _directory.EnterpriseOids.Add(new EnterpriseOidEntry("1.3.6.1.4.1.99999.2", "A template", TemplateOid));
        _directory.EnterpriseOids.Add(new EnterpriseOidEntry("1.3.6.1.4.1.99999.3", "An issuance policy", IssuancePolicy));

        await RefreshAsync();

        Assert.Null(_catalog.ExtendedKeyUsageNames.Resolve("1.3.6.1.4.1.99999.2").Name);
        Assert.Null(_catalog.ExtendedKeyUsageNames.Resolve("1.3.6.1.4.1.99999.3").Name);
    }

    [Fact]
    public async Task An_entry_without_a_display_name_or_an_OID_names_nothing_and_the_first_of_two_with_one_OID_stands()
    {
        _directory.EnterpriseOids.Add(new EnterpriseOidEntry("1.3.6.1.4.1.99999.4", string.Empty, ApplicationPolicy));
        _directory.EnterpriseOids.Add(new EnterpriseOidEntry(string.Empty, "Nameless OID", ApplicationPolicy));
        _directory.EnterpriseOids.Add(new EnterpriseOidEntry("1.3.6.1.4.1.99999.5", "First", ApplicationPolicy));
        _directory.EnterpriseOids.Add(new EnterpriseOidEntry("1.3.6.1.4.1.99999.5", "Second", ApplicationPolicy));

        await RefreshAsync();

        Assert.Null(_catalog.ExtendedKeyUsageNames.Resolve("1.3.6.1.4.1.99999.4").Name);
        Assert.Null(_catalog.ExtendedKeyUsageNames.Resolve(string.Empty).Name);
        Assert.Equal("First", _catalog.ExtendedKeyUsageNames.Resolve("1.3.6.1.4.1.99999.5").Name);
    }

    [Fact]
    public async Task A_read_that_returns_no_OID_container_leaves_only_the_built_in_names()
    {
        _directory.OmitEnterpriseOids = true;

        await RefreshAsync();

        Assert.Null(_catalog.ExtendedKeyUsageNames.Resolve("1.3.6.1.4.1.99999.1").Name);
        Assert.Equal("Client Authentication", _catalog.ExtendedKeyUsageNames.Resolve("1.3.6.1.5.5.7.3.2").Name);
    }

    [Fact]
    public async Task A_later_read_replaces_the_names_and_an_outage_keeps_them()
    {
        _directory.EnterpriseOids.Add(new EnterpriseOidEntry("1.3.6.1.4.1.99999.1", "Old name", ApplicationPolicy));
        await RefreshAsync();

        _directory.Failure = new InvalidOperationException("The domain controller is gone.");
        await RefreshAsync();

        Assert.Equal("Old name", _catalog.ExtendedKeyUsageNames.Resolve("1.3.6.1.4.1.99999.1").Name);

        _directory.Failure = null;
        _directory.EnterpriseOids.Clear();
        _directory.EnterpriseOids.Add(new EnterpriseOidEntry("1.3.6.1.4.1.99999.1", "New name", ApplicationPolicy));
        await RefreshAsync();

        Assert.Equal("New name", _catalog.ExtendedKeyUsageNames.Resolve("1.3.6.1.4.1.99999.1").Name);
    }
}
