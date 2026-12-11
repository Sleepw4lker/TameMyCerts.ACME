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
/// The conditions a refresh finds in the directory and that last until someone acts on them: each
/// is written once when it appears and once when it clears, and not while it persists, since the
/// Diagnostic Log ships at Warning and a line per refresh would bury everything else.
/// </summary>
public sealed class DiscoveryConditionLoggingTests
{
    private const string FirstCa = "CONTOSO-ISSUING-CA";
    private const string SecondCa = "CONTOSO-SECOND-CA";
    private const string Template = "AcmeWebServer";
    private const string Successor = "AcmeWebServerV2";
    private const string Retired = "AcmeWebServerV1";

    private static readonly byte[] s_sixWeeks = PkiPeriodBytes(TimeSpan.FromDays(42));

    private readonly FakeActiveDirectoryReader _directory = new();
    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(2026, 3, 1, 12, 0, 0, TimeSpan.Zero));
    private readonly RecordingLogger<DiscoveredCertificationAuthorityCatalog> _log = new();
    private readonly DiscoveredCertificationAuthorityCatalog _catalog;

    public DiscoveryConditionLoggingTests()
    {
        _catalog = NewCatalog();
    }

    private DiscoveredCertificationAuthorityCatalog NewCatalog() => new(
        _directory,
        new FakeEnrollmentIdentityToken(),
        new FakeRequestAgentCertificateStore(),
        new FakeKeyAlgorithmSupport(),
        new CertificationAuthorityReachabilityMonitor(new FakeAuditSink(), new CorrelationContext(NullLogger<CorrelationContext>.Instance), NullLogger<CertificationAuthorityReachabilityMonitor>.Instance, TimeProvider.System),
        _clock,
        new FakeAuditSink(),
        new CorrelationContext(NullLogger<CorrelationContext>.Instance),
        _log);

    private static byte[] PkiPeriodBytes(TimeSpan period)
    {
        byte[] value = new byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteInt64LittleEndian(value, -period.Ticks);
        return value;
    }

    private void Publish(string certificationAuthority, params string[] templates) =>
        _directory.EnrollmentServices.Add(new EnrollmentServiceEntry(certificationAuthority, templates, Sddl.GrantingEnrollToAuthenticatedUsers()));

    private void Unpublish(string certificationAuthority) =>
        _directory.EnrollmentServices.RemoveAll(entry => entry.CommonName == certificationAuthority);

    private void Hold(
        string name,
        bool usableOverlapPeriod = true,
        IReadOnlyList<string>? supersededTemplates = null,
        bool readableSecurityDescriptor = true,
        string? oid = null) =>
        _directory.CertificateTemplates.Add(new CertificateTemplateEntry(
            name,
            oid ?? TestOids.For(name),
            name,
            Flags: 0,
            CertificateNameFlags: 0x1,
            EnrollmentFlags: 0,
            Revision: 100,
            OverlapPeriod: usableOverlapPeriod ? s_sixWeeks : null,
            readableSecurityDescriptor ? Sddl.GrantingEnrollTo(FakeEnrollmentIdentityToken.Sid) : null,
            SchemaVersion: 4,
            RequestAgentSignatureCount: 0,
            PrivateKeyFlags: 0,
            RequestAgentApplicationPolicies: ["msPKI-Asymmetric-Algorithm`PZPWSTR`RSA`msPKI-Hash-Algorithm`PZPWSTR`SHA1`msPKI-Key-Usage`DWORD`16777215`"],
            RequestAgentIssuancePolicies: [],
            ExtendedKeyUsages: ["1.3.6.1.5.5.7.3.1"],
            MinimumKeySize: 2048,
            SupersededTemplates: supersededTemplates ?? []));

    private void Drop(string name) => _directory.CertificateTemplates.RemoveAll(entry => entry.CommonName == name);

    private async Task RefreshAsync(int times = 1)
    {
        for (int index = 0; index < times; index++)
        {
            await _catalog.RefreshAsync(TestContext.Current.CancellationToken);
        }
    }

    private List<string> Lines(LogLevel level, string containing) =>
        [.. _log.Entries.Where(entry => entry.Level == level && entry.Message.Contains(containing)).Select(entry => entry.Message)];

    private void Certify(string certificationAuthority, byte[] certificate)
    {
        int index = _directory.EnrollmentServices.FindIndex(entry => entry.CommonName == certificationAuthority);
        _directory.EnrollmentServices[index] = _directory.EnrollmentServices[index] with { Certificates = [certificate] };
    }

    [Fact]
    public async Task A_Certification_Authority_that_is_a_root_is_warned_about_once_while_it_lasts_and_flagged_in_the_view()
    {
        Publish(FirstCa);
        Publish(SecondCa);
        Certify(FirstCa, CertificationAuthorityCertificates.Root());
        Certify(SecondCa, CertificationAuthorityCertificates.Subordinate());

        await RefreshAsync(times: 3);

        Assert.Single(Lines(LogLevel.Warning, $"Certification Authority {FirstCa} has a self-signed certificate"));
        Assert.Empty(Lines(LogLevel.Warning, SecondCa));
        Assert.True(_catalog.CertificationAuthorities.Single(ca => ca.Name == FirstCa).IsRoot);
        Assert.False(_catalog.CertificationAuthorities.Single(ca => ca.Name == SecondCa).IsRoot);
    }

    [Fact]
    public async Task A_Certification_Authority_that_stops_being_a_root_is_noted_as_cleared_once()
    {
        Publish(FirstCa);
        Certify(FirstCa, CertificationAuthorityCertificates.Root());
        await RefreshAsync();

        Certify(FirstCa, CertificationAuthorityCertificates.Subordinate());
        await RefreshAsync(times: 2);

        Assert.Single(Lines(LogLevel.Information, $"Certification Authority {FirstCa} no longer has a self-signed certificate"));
    }

    [Fact]
    public async Task A_published_template_missing_from_the_directory_is_warned_about_once_while_it_lasts()
    {
        Publish(FirstCa, Template);

        await RefreshAsync(times: 3);

        Assert.Single(Lines(LogLevel.Warning, $"publishes Certificate Template {Template}"));
        Assert.Empty(Lines(LogLevel.Information, Template));
    }

    [Fact]
    public async Task A_missing_published_template_that_is_found_is_noted_as_cleared_once()
    {
        Publish(FirstCa, Template);
        await RefreshAsync();

        Hold(Template);
        await RefreshAsync(times: 2);

        Assert.Single(Lines(LogLevel.Information, $"no longer publishes a Certificate Template {Template}"));
        Assert.Single(Lines(LogLevel.Warning, Template));
    }

    [Fact]
    public async Task A_missing_published_template_that_is_unpublished_is_noted_as_cleared()
    {
        Publish(FirstCa, Template);
        await RefreshAsync();

        Unpublish(FirstCa);
        Publish(FirstCa);
        await RefreshAsync();

        Assert.Single(Lines(LogLevel.Information, $"no longer publishes a Certificate Template {Template}"));
    }

    [Fact]
    public async Task A_published_template_that_goes_missing_again_is_warned_about_again()
    {
        Publish(FirstCa, Template);
        Hold(Template);
        await RefreshAsync();

        Drop(Template);
        await RefreshAsync();
        Hold(Template);
        await RefreshAsync();
        Drop(Template);
        await RefreshAsync();

        Assert.Equal(2, Lines(LogLevel.Warning, $"publishes Certificate Template {Template}").Count);
        Assert.Single(Lines(LogLevel.Information, $"no longer publishes a Certificate Template {Template}"));
    }

    [Fact]
    public async Task The_same_template_missing_on_two_Certification_Authorities_is_two_Warnings()
    {
        Publish(FirstCa, Template);
        Publish(SecondCa, Template);

        await RefreshAsync(times: 2);

        Assert.Single(Lines(LogLevel.Warning, $"Authority {FirstCa} publishes"));
        Assert.Single(Lines(LogLevel.Warning, $"Authority {SecondCa} publishes"));
    }

    [Fact]
    public async Task One_Certification_Authority_clearing_does_not_clear_the_other()
    {
        Publish(FirstCa, Template);
        Publish(SecondCa, Template);
        await RefreshAsync();

        Unpublish(FirstCa);
        Publish(FirstCa);
        await RefreshAsync();

        Assert.Single(Lines(LogLevel.Information, $"Authority {FirstCa} no longer"));
        Assert.Empty(Lines(LogLevel.Information, $"Authority {SecondCa} no longer"));
    }

    [Fact]
    public async Task A_superseded_template_missing_from_the_directory_is_warned_about_once_while_it_lasts()
    {
        Publish(FirstCa, Successor);
        Hold(Successor, supersededTemplates: [Retired]);

        await RefreshAsync(times: 3);

        Assert.Single(Lines(LogLevel.Warning, $"names {Retired} among"));
        Assert.Empty(Lines(LogLevel.Information, Retired));
    }

    [Fact]
    public async Task A_superseded_template_that_is_found_or_no_longer_named_is_noted_as_cleared_once()
    {
        Publish(FirstCa, Successor);
        Hold(Successor, supersededTemplates: [Retired]);
        await RefreshAsync();

        Hold(Retired);
        await RefreshAsync(times: 2);

        Assert.Single(Lines(LogLevel.Information, $"no longer names a missing {Retired}"));
    }

    [Fact]
    public async Task A_superseded_template_that_goes_missing_again_is_warned_about_again()
    {
        Publish(FirstCa, Successor);
        Hold(Successor, supersededTemplates: [Retired]);
        Hold(Retired);
        await RefreshAsync();

        Drop(Retired);
        await RefreshAsync(times: 2);

        Assert.Single(Lines(LogLevel.Warning, $"names {Retired} among"));
        Assert.Empty(Lines(LogLevel.Information, Retired));

        Hold(Retired);
        await RefreshAsync();
        Drop(Retired);
        await RefreshAsync();

        Assert.Equal(2, Lines(LogLevel.Warning, $"names {Retired} among").Count);
    }

    [Fact]
    public async Task Two_missing_superseded_templates_of_one_successor_are_two_conditions()
    {
        Publish(FirstCa, Successor);
        Hold(Successor, supersededTemplates: [Retired, "AcmeWebServerV0"]);

        await RefreshAsync(times: 2);

        Assert.Single(Lines(LogLevel.Warning, $"names {Retired} among"));
        Assert.Single(Lines(LogLevel.Warning, "names AcmeWebServerV0 among"));
    }

    [Fact]
    public async Task An_unusable_overlap_period_is_warned_about_once_while_it_lasts()
    {
        Publish(FirstCa, Template);
        Hold(Template, usableOverlapPeriod: false);

        await RefreshAsync(times: 3);

        Assert.Single(Lines(LogLevel.Warning, "no usable pKIOverlapPeriod"));
        Assert.Empty(Lines(LogLevel.Information, "pKIOverlapPeriod"));
    }

    [Fact]
    public async Task An_overlap_period_that_becomes_usable_is_noted_as_cleared_once()
    {
        Publish(FirstCa, Template);
        Hold(Template, usableOverlapPeriod: false);
        await RefreshAsync();

        Drop(Template);
        Hold(Template);
        await RefreshAsync(times: 2);

        Assert.Single(Lines(LogLevel.Information, "now carries a usable pKIOverlapPeriod"));
    }

    [Fact]
    public async Task An_overlap_period_that_becomes_unusable_again_is_warned_about_again()
    {
        Publish(FirstCa, Template);
        Hold(Template, usableOverlapPeriod: false);
        await RefreshAsync();

        Drop(Template);
        Hold(Template);
        await RefreshAsync();
        Drop(Template);
        Hold(Template, usableOverlapPeriod: false);
        await RefreshAsync();

        Assert.Equal(2, Lines(LogLevel.Warning, "no usable pKIOverlapPeriod").Count);
    }

    [Fact]
    public async Task An_unusable_overlap_period_survives_the_security_descriptor_becoming_unreadable()
    {
        Publish(FirstCa, Template);
        Hold(Template, usableOverlapPeriod: false);
        await RefreshAsync();

        Drop(Template);
        Hold(Template, usableOverlapPeriod: false, readableSecurityDescriptor: false);
        await RefreshAsync(times: 2);

        Assert.Single(Lines(LogLevel.Warning, "no usable pKIOverlapPeriod"));
        Assert.Empty(Lines(LogLevel.Information, "pKIOverlapPeriod"));
    }

    [Fact]
    public async Task A_missing_superseded_template_survives_the_security_descriptor_becoming_unreadable()
    {
        Publish(FirstCa, Successor);
        Hold(Successor, supersededTemplates: [Retired]);
        await RefreshAsync();

        Drop(Successor);
        Hold(Successor, supersededTemplates: [Retired], readableSecurityDescriptor: false);
        await RefreshAsync(times: 2);

        Assert.Single(Lines(LogLevel.Warning, $"names {Retired} among"));
        Assert.Empty(Lines(LogLevel.Information, Retired));
    }

    [Fact]
    public async Task Two_templates_that_supersede_each_other_are_warned_about_once_naming_both()
    {
        Publish(FirstCa, Successor, Retired);
        Hold(Successor, supersededTemplates: [Retired]);
        Hold(Retired, supersededTemplates: [Successor]);

        await RefreshAsync(times: 3);

        string line = Assert.Single(Lines(LogLevel.Warning, "name each other"));
        Assert.StartsWith($"Certificate Templates '{Retired}' and '{Successor}' name each other among", line);
        Assert.Empty(Lines(LogLevel.Information, "name each other"));
    }

    [Fact]
    public async Task Three_templates_that_supersede_each_other_in_a_cycle_are_one_condition_naming_all_three()
    {
        Publish(FirstCa, Template, Successor, Retired);
        Hold(Successor, supersededTemplates: [Template]);
        Hold(Template, supersededTemplates: [Retired]);
        Hold(Retired, supersededTemplates: [Successor]);

        await RefreshAsync(times: 2);

        string line = Assert.Single(Lines(LogLevel.Warning, "name each other"));
        Assert.StartsWith($"Certificate Templates '{Template}', '{Retired}' and '{Successor}' name each other", line);
    }

    [Fact]
    public async Task Templates_that_supersede_one_template_along_two_paths_are_no_cycle()
    {
        // The first template visited reaches the last one directly, which closes as a group of its
        // own, and then again through the middle one. The middle one meets a closed template there,
        // not one on the current path, so nothing names each other.
        Publish(FirstCa, Template, Successor, Retired);
        Hold(Template, supersededTemplates: [Successor, Retired]);
        Hold(Retired, supersededTemplates: [Successor]);
        Hold(Successor);

        await RefreshAsync();

        Assert.Empty(Lines(LogLevel.Warning, "name each other"));
    }

    [Fact]
    public async Task Templates_that_stop_superseding_each_other_are_noted_as_cleared_once()
    {
        Publish(FirstCa, Successor, Retired);
        Hold(Successor, supersededTemplates: [Retired]);
        Hold(Retired, supersededTemplates: [Successor]);
        await RefreshAsync();

        Drop(Retired);
        Hold(Retired);
        await RefreshAsync(times: 2);

        Assert.Single(Lines(LogLevel.Information, $"Certificate Templates '{Retired}' and '{Successor}' no longer name each other"));
        Assert.Single(Lines(LogLevel.Warning, "name each other"));
    }

    [Fact]
    public async Task Templates_that_supersede_each_other_are_warned_about_once_more_after_a_restart()
    {
        Hold(Successor, supersededTemplates: [Retired]);
        Hold(Retired, supersededTemplates: [Successor]);
        await RefreshAsync();

        await NewCatalog().RefreshAsync(TestContext.Current.CancellationToken);

        Assert.Equal(2, Lines(LogLevel.Warning, "name each other").Count);
    }

    [Fact]
    public async Task Templates_that_supersede_each_other_are_warned_about_whether_or_not_they_can_be_served()
    {
        Hold(Successor, supersededTemplates: [Retired], readableSecurityDescriptor: false);
        Hold(Retired, supersededTemplates: [Successor], readableSecurityDescriptor: false);

        await RefreshAsync();

        Assert.Single(Lines(LogLevel.Warning, "name each other"));
    }

    [Fact]
    public async Task A_template_that_names_itself_is_not_warned_about()
    {
        Publish(FirstCa, Template);
        Hold(Template, supersededTemplates: [Template]);

        await RefreshAsync();

        Assert.Empty(Lines(LogLevel.Warning, "name each other"));
    }

    [Fact]
    public async Task A_chain_of_supersession_without_a_cycle_is_not_warned_about()
    {
        // AcmeWebServerV3 supersedes V2, which supersedes V1, which supersedes the first one; a
        // second successor names V2 too.
        Hold("AcmeWebServerV3", supersededTemplates: [Successor]);
        Hold(Successor, supersededTemplates: [Retired]);
        Hold(Retired, supersededTemplates: [Template]);
        Hold(Template);
        Hold("AcmeWebServerV4", supersededTemplates: [Successor]);

        await RefreshAsync();

        Assert.Empty(Lines(LogLevel.Warning, "name each other"));
    }

    [Fact]
    public async Task Templates_without_an_OID_of_their_own_take_no_part_in_a_cycle()
    {
        // By OID alone, the first template and the third would be one, and close a cycle through
        // the second. Neither can be told apart from the other, so neither supersedes anything.
        const string sharedOid = "1.3.6.1.4.1.311.21.8.1000.1";
        Hold(Template, supersededTemplates: [Successor], oid: sharedOid);
        Hold(Successor, supersededTemplates: [Retired]);
        Hold(Retired, oid: sharedOid);
        Hold("AcmeWebServerV0", supersededTemplates: [Template], oid: string.Empty);

        await RefreshAsync();

        Assert.Empty(Lines(LogLevel.Warning, "name each other"));
    }

    [Fact]
    public async Task A_refresh_that_could_not_read_the_directory_clears_nothing()
    {
        Publish(FirstCa, Template);
        await RefreshAsync();

        _directory.Failure = new InvalidOperationException("The server is down.");
        await RefreshAsync();
        _directory.Failure = null;
        await RefreshAsync();

        Assert.Single(Lines(LogLevel.Warning, "publishes Certificate Template"));
        Assert.Empty(Lines(LogLevel.Information, "no longer"));
    }

    [Fact]
    public async Task A_restart_announces_a_condition_that_still_holds_once_more()
    {
        Publish(FirstCa, Template);
        await RefreshAsync();

        await NewCatalog().RefreshAsync(TestContext.Current.CancellationToken);

        Assert.Equal(2, Lines(LogLevel.Warning, "publishes Certificate Template").Count);
    }
}
