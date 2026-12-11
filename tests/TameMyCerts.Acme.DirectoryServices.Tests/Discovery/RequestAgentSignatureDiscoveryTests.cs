using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.DirectoryServices.Discovery;
using TameMyCerts.Acme.DirectoryServices.Ports;
using TameMyCerts.Acme.DirectoryServices.Tests.Fakes;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Directory;

namespace TameMyCerts.Acme.DirectoryServices.Tests.Discovery;

/// <summary>
/// What discovery makes of a Certificate Template that demands an authorized signature: how much
/// it demands, which application policies it demands of one, and which Request Agent Certificate
/// from the host's store can give it.
/// </summary>
/// <remarks>
/// The reading of <c>msPKI-RA-Application-Policies</c> is exercised here rather than against the
/// parser, because the parser is an implementation detail of the view and the attribute's syntax
/// is decided from the template's schema version. A test that read it directly would be free to
/// disagree with what the schema version implies.
/// </remarks>
public sealed class RequestAgentSignatureDiscoveryTests
{
    private const string CaName = "CONTOSO-ISSUING-CA";
    private const string TemplateName = "AcmeWebServer";

    private const int EnrolleeSuppliesSubject = 0x1;
    private const int UseLegacyProvider = 0x100;

    private const string Agent = "1.3.6.1.4.1.311.20.2.1";
    private const string ServerAuthentication = "1.3.6.1.5.5.7.3.1";
    private const string HighAssurance = "1.3.6.1.4.1.311.21.8.1.2.3.4.5.6.402";

    private readonly FakeActiveDirectoryReader _directory = new();
    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(2026, 3, 1, 12, 0, 0, TimeSpan.Zero));
    private readonly FakeRequestAgentCertificateStore _store = new();
    private readonly FakeKeyAlgorithmSupport _keySupport = new();
    private readonly DiscoveredCertificationAuthorityCatalog _catalog;

    public RequestAgentSignatureDiscoveryTests()
    {
        _catalog = new DiscoveredCertificationAuthorityCatalog(
            _directory,
            new FakeEnrollmentIdentityToken(),
            _store,
            _keySupport,
            new CertificationAuthorityReachabilityMonitor(new FakeAuditSink(), new CorrelationContext(NullLogger<CorrelationContext>.Instance), NullLogger<CertificationAuthorityReachabilityMonitor>.Instance, TimeProvider.System),
            _clock,
            new FakeAuditSink(),
            new CorrelationContext(NullLogger<CorrelationContext>.Instance),
            NullLogger<DiscoveredCertificationAuthorityCatalog>.Instance);
    }

    private DateTime Now => _clock.GetUtcNow().UtcDateTime;

    private void Template(
        int signatureCount,
        int schemaVersion = 2,
        int privateKeyFlags = 0,
        IReadOnlyList<string>? applicationPolicies = null,
        IReadOnlyList<string>? issuancePolicies = null)
    {
        _directory.EnrollmentServices.Add(new EnrollmentServiceEntry(CaName, [TemplateName], Sddl.GrantingEnrollToAuthenticatedUsers()));
        _directory.CertificateTemplates.Add(new CertificateTemplateEntry(
            TemplateName,
            TestOids.For(TemplateName),
            "ACME Web Server",
            Flags: 0,
            EnrolleeSuppliesSubject,
            EnrollmentFlags: 0,
            Revision: 100,
            OverlapPeriod: null,
            Sddl.GrantingEnrollTo(FakeEnrollmentIdentityToken.Sid),
            schemaVersion,
            signatureCount,
            privateKeyFlags,
            applicationPolicies ?? [],
            issuancePolicies ?? [],
            ExtendedKeyUsages: [ServerAuthentication],
            MinimumKeySize: 2048,
            SupersededTemplates: []));
    }

    private async Task<RequestAgentSignatureRequirement> SignatureAsync()
    {
        await _catalog.RefreshAsync(TestContext.Current.CancellationToken);

        return Assert.Single(Assert.Single(_catalog.CertificationAuthorities).CertificateTemplates).RequestAgentSignature;
    }

    /// <summary>
    /// The template is left out of the view: an attribute that cannot be read is what only a hand
    /// edit leaves behind, and the template is skipped and logged rather than reported (ADR 0115).
    /// </summary>
    private async Task AssertSkippedAsync()
    {
        await _catalog.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.Empty(Assert.Single(_catalog.CertificationAuthorities).CertificateTemplates);
    }

    [Fact]
    public async Task A_template_demanding_no_signature_is_not_matched_against_the_store_at_all()
    {
        _store.Add("AAAA", Now);
        Template(signatureCount: 0);

        RequestAgentSignatureRequirement signature = await SignatureAsync();

        Assert.False(signature.IsDemanded);
        Assert.Null(signature.Signer);
        Assert.Null(signature.Certificate.Selected);
    }

    [Fact]
    public async Task A_template_demanding_a_signature_is_given_the_Request_Agent_Certificate_the_store_holds()
    {
        _store.Add("AAAA", Now);
        Template(signatureCount: 1);

        RequestAgentSignatureRequirement signature = await SignatureAsync();

        Assert.True(signature.IsDemanded);
        Assert.Equal("AAAA", signature.Signer?.Thumbprint);
    }

    [Fact]
    public async Task A_template_demanding_a_signature_the_store_cannot_give_carries_the_demand_and_no_certificate()
    {
        Template(signatureCount: 1);

        RequestAgentSignatureRequirement signature = await SignatureAsync();

        Assert.True(signature.IsDemanded);
        Assert.Null(signature.Signer);
    }

    [Fact]
    public async Task The_number_of_signatures_the_template_demands_is_carried_as_it_stands()
    {
        _store.Add("AAAA", Now);
        Template(signatureCount: 2);

        Assert.Equal(2, (await SignatureAsync()).RequiredCount);
    }

    [Fact]
    public async Task An_older_template_has_its_required_policies_read_as_a_plain_list_of_identifiers()
    {
        _store.Add("AAAA", Now, [Agent, ServerAuthentication]);
        _store.Add("BBBB", Now.AddDays(1), [Agent]);
        Template(signatureCount: 1, schemaVersion: 2, applicationPolicies: [$"{Agent},{ServerAuthentication}"]);

        // The newer certificate does not carry Server Authentication, so the older one signs.
        Assert.Equal("AAAA", (await SignatureAsync()).Signer?.Thumbprint);
    }

    [Fact]
    public async Task A_newer_template_has_its_required_policies_and_its_key_algorithm_read_out_of_the_same_property_set()
    {
        _store.Add("AAAA", Now, [Agent]);
        Template(
            signatureCount: 1,
            schemaVersion: 3,
            applicationPolicies: [$"msPKI-Asymmetric-Algorithm`PZPWSTR`ECDSA_P384`msPKI-RA-Application-Policies`PZPWSTR`{Agent}`"]);

        await _catalog.RefreshAsync(TestContext.Current.CancellationToken);
        CertificateTemplate template = Assert.Single(Assert.Single(_catalog.CertificationAuthorities).CertificateTemplates);

        Assert.Equal("AAAA", template.RequestAgentSignature.Signer?.Thumbprint);
        Assert.Equal("ECDSA_P384", template.Key.StatedAlgorithm);
        Assert.Null(Servability.TemplateDefectOf(template));
    }

    [Fact]
    public async Task A_newer_template_has_its_required_policies_read_out_of_the_property_set()
    {
        _store.Add("AAAA", Now, [Agent, ServerAuthentication]);
        _store.Add("BBBB", Now.AddDays(1), [Agent]);
        Template(
            signatureCount: 1,
            schemaVersion: 3,
            applicationPolicies:
            [
                "msPKI-Asymmetric-Algorithm`PZPWSTR`RSA`msPKI-Key-Security-Descriptor`PZPWSTR`D:P(A;;GA;;;SY)(A;;GA;;;BA)`" +
                $"msPKI-RA-Application-Policies`PZPWSTR`{Agent},{ServerAuthentication}`",
            ]);

        // The key security descriptor shares the attribute with the policies; read as a list of
        // identifiers it is nonsense, and the template would be skipped for it.
        Assert.Equal("AAAA", (await SignatureAsync()).Signer?.Thumbprint);
    }

    [Fact]
    public async Task A_version_4_template_asking_for_a_legacy_provider_falls_back_to_the_plain_list()
    {
        _store.Add("AAAA", Now);
        Template(signatureCount: 1, schemaVersion: 4, privateKeyFlags: UseLegacyProvider, applicationPolicies: [Agent]);

        Assert.Equal("AAAA", (await SignatureAsync()).Signer?.Thumbprint);
    }

    [Fact]
    public async Task A_version_4_template_with_a_key_storage_provider_reads_the_property_set()
    {
        _store.Add("AAAA", Now);
        Template(
            signatureCount: 1,
            schemaVersion: 4,
            applicationPolicies: [$"msPKI-Asymmetric-Algorithm`PZPWSTR`RSA`msPKI-RA-Application-Policies`PZPWSTR`{Agent}`"]);

        Assert.Equal("AAAA", (await SignatureAsync()).Signer?.Thumbprint);
    }

    [Fact]
    public async Task A_required_policy_attribute_that_cannot_be_read_leaves_the_template_out_of_the_view()
    {
        _store.Add("AAAA", Now);
        Template(signatureCount: 1, schemaVersion: 3, applicationPolicies: ["msPKI-RA-Application-Policies`PZPWSTR`"]);

        await AssertSkippedAsync();
    }

    [Theory]
    [InlineData("D:P(A;;GA;;;SY)")]
    [InlineData("1")]
    [InlineData("1.")]
    [InlineData("1.3.6.1.4.1.311.20.2.x")]
    public async Task A_policy_that_is_not_an_object_identifier_makes_the_attribute_unreadable(string value)
    {
        _store.Add("AAAA", Now);
        Template(signatureCount: 1, applicationPolicies: [value]);

        await AssertSkippedAsync();
    }

    [Fact]
    public async Task A_property_set_whose_policy_value_is_not_an_object_identifier_is_unreadable_too()
    {
        // The value in the right property, but not a policy: a key security descriptor written
        // where the application policies belong, say.
        _store.Add("AAAA", Now);
        Template(
            signatureCount: 1,
            schemaVersion: 3,
            applicationPolicies: ["msPKI-RA-Application-Policies`PZPWSTR`D:P(A;;GA;;;SY)`"]);

        await AssertSkippedAsync();
    }

    [Fact]
    public async Task A_property_set_that_does_not_end_with_a_separator_is_read_as_it_stands()
    {
        _store.Add("AAAA", Now);
        Template(
            signatureCount: 1,
            schemaVersion: 3,
            applicationPolicies: [$"msPKI-Asymmetric-Algorithm`PZPWSTR`RSA`msPKI-RA-Application-Policies`PZPWSTR`{Agent}"]);

        Assert.Equal("AAAA", (await SignatureAsync()).Signer?.Thumbprint);
    }

    [Fact]
    public async Task An_empty_entry_in_a_list_of_policies_is_passed_over_rather_than_refusing_the_list()
    {
        // A trailing comma is not a syntax error worth refusing a Certificate Template over.
        _store.Add("AAAA", Now);
        Template(signatureCount: 1, applicationPolicies: [$" {Agent} ,"]);

        Assert.Equal("AAAA", (await SignatureAsync()).Signer?.Thumbprint);
    }

    [Fact]
    public async Task The_issuance_policies_the_template_requires_in_the_signature_decide_which_certificate_signs()
    {
        // msPKI-RA-Policies: the Issuance Requirements tab's "Issuance policies" list. The newer
        // certificate does not carry the policy, so the Certification Authority would reject it.
        _store.Add("CARRIES", Now, issuancePolicies: [HighAssurance]);
        _store.Add("NEWER", Now.AddDays(1));
        Template(
            signatureCount: 1,
            schemaVersion: 4,
            applicationPolicies: [$"msPKI-Asymmetric-Algorithm`PZPWSTR`RSA`msPKI-RA-Application-Policies`PZPWSTR`{Agent}`"],
            issuancePolicies: [HighAssurance]);

        await _catalog.RefreshAsync(TestContext.Current.CancellationToken);
        CertificateTemplate template = Assert.Single(Assert.Single(_catalog.CertificationAuthorities).CertificateTemplates);

        Assert.Equal("CARRIES", template.RequestAgentSignature.Signer?.Thumbprint);
        Assert.Null(Servability.TemplateDefectOf(template));
    }

    [Fact]
    public async Task A_template_whose_issuance_policies_no_certificate_carries_is_refused_for_that()
    {
        _store.Add("AAAA", Now);
        Template(
            signatureCount: 1,
            schemaVersion: 4,
            applicationPolicies: [$"msPKI-Asymmetric-Algorithm`PZPWSTR`RSA`msPKI-RA-Application-Policies`PZPWSTR`{Agent}`"],
            issuancePolicies: [HighAssurance]);

        await _catalog.RefreshAsync(TestContext.Current.CancellationToken);
        CertificateTemplate template = Assert.Single(Assert.Single(_catalog.CertificationAuthorities).CertificateTemplates);

        Assert.Null(template.RequestAgentSignature.Signer);
        Assert.Equal(ServabilityDefect.RequestAgentIssuancePolicyNotCarried, Servability.TemplateDefectOf(template));
    }

    [Fact]
    public async Task A_template_requiring_issuance_policies_but_no_signature_is_not_matched_against_the_store()
    {
        // The list can stay behind after the number of authorized signatures is set back to zero;
        // with no signature demanded it demands nothing.
        Template(signatureCount: 0, issuancePolicies: [HighAssurance]);

        await _catalog.RefreshAsync(TestContext.Current.CancellationToken);
        CertificateTemplate template = Assert.Single(Assert.Single(_catalog.CertificationAuthorities).CertificateTemplates);

        Assert.False(template.RequestAgentSignature.IsDemanded);
    }

    [Fact]
    public async Task A_template_naming_no_application_policy_still_requires_the_Certificate_Request_Agent_one()
    {
        // Otherwise a search with no policy criterion would reach the host's own TLS certificate.
        _store.Add("TLSCERT", Now, [ServerAuthentication]);
        Template(signatureCount: 1);

        Assert.Null((await SignatureAsync()).Signer);
    }

    [Fact]
    public async Task A_certificate_store_that_cannot_be_read_leaves_every_other_Certificate_Template_alone()
    {
        // Not an outage of the same kind as a domain controller's: only templates that demand a
        // signature depend on the store, so the view is built without candidates.
        _store.ReadFailure = new InvalidOperationException("the store is unreadable");
        Template(signatureCount: 1);

        RequestAgentSignatureRequirement signature = await SignatureAsync();

        Assert.True(signature.IsDemanded);
        Assert.Null(signature.Signer);
    }

    [Fact]
    public async Task Why_the_certificate_store_could_not_be_read_is_kept_until_a_refresh_reads_it()
    {
        // The background cycle writes Admin Event 6525 from it (ADR 0009).
        Assert.Null(_catalog.RequestAgentStoreFailure);

        _store.ReadFailure = new InvalidOperationException("the store is unreadable");
        await _catalog.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.Equal("the store is unreadable", _catalog.RequestAgentStoreFailure);

        _store.ReadFailure = null;
        await _catalog.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.Null(_catalog.RequestAgentStoreFailure);
    }

    [Fact]
    public async Task A_version_1_template_is_carried_with_its_schema_version_so_that_it_can_be_refused_for_it()
    {
        Template(signatureCount: 0, schemaVersion: 1);

        await _catalog.RefreshAsync(TestContext.Current.CancellationToken);

        CertificateTemplate template =
            Assert.Single(Assert.Single(_catalog.CertificationAuthorities).CertificateTemplates);

        Assert.Equal(1, template.SchemaVersion);
        Assert.Equal(ServabilityDefect.TemplateSchemaVersionUnsupported, Servability.TemplateDefectOf(template));
    }

    [Fact]
    public async Task A_template_the_directory_holds_no_schema_version_for_is_a_version_1_template()
    {
        Template(signatureCount: 0, schemaVersion: 0);

        await _catalog.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.Equal(
            1,
            Assert.Single(Assert.Single(_catalog.CertificationAuthorities).CertificateTemplates).SchemaVersion);
    }
}
