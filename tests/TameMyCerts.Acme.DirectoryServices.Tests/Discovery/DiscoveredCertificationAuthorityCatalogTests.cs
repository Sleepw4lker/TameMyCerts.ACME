using System.Security.Principal;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.DirectoryServices.Discovery;
using TameMyCerts.Acme.DirectoryServices.Ports;
using TameMyCerts.Acme.DirectoryServices.Tests.Fakes;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.DirectoryServices.Tests.Discovery;

/// <summary>
/// The catalog Active Directory discovery builds. It supplies facts — what each Certification
/// Authority publishes, and for each Certificate Template whether Enroll is held, what its flags
/// say and which key it issues for — and whether a template is Servable is decided above it.
/// </summary>
public sealed class DiscoveredCertificationAuthorityCatalogTests
{
    private const string CaName = "CONTOSO-ISSUING-CA";
    private const string TemplateName = "AcmeWebServer";

    private const int EnrolleeSuppliesSubject = 0x1;
    private const int PendAllRequests = 0x2;
    private const int IsCa = 0x80;
    private const int IsCrossCa = 0x800;
    private const int UseLegacyProvider = 0x100;
    private const string ServerAuthentication = "1.3.6.1.5.5.7.3.1";

    /// <summary>The property set the console writes for a key storage provider template, as a lab export shows it.</summary>
    private static string PropertySet(string algorithm) =>
        $"msPKI-Asymmetric-Algorithm`PZPWSTR`{algorithm}`msPKI-Hash-Algorithm`PZPWSTR`SHA1`msPKI-Key-Usage`DWORD`16777215`" +
        "msPKI-Symmetric-Algorithm`PZPWSTR`3DES`msPKI-Symmetric-Key-Length`DWORD`168`";

    private static readonly byte[] s_sixWeeks = PkiPeriodBytes(TimeSpan.FromDays(42));
    private static readonly byte[] s_oneYear = PkiPeriodBytes(TimeSpan.FromDays(365));

    private readonly FakeActiveDirectoryReader _directory = new();
    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(2026, 3, 1, 12, 0, 0, TimeSpan.Zero));
    private readonly FakeAuditSink _audit = new();
    private readonly CorrelationContext _correlation = new(NullLogger<CorrelationContext>.Instance);
    private readonly FakeRequestAgentCertificateStore _requestAgentCertificates = new();
    private readonly FakeKeyAlgorithmSupport _keySupport = new();
    private readonly CertificationAuthorityReachabilityMonitor _answers = new(new FakeAuditSink(), new CorrelationContext(NullLogger<CorrelationContext>.Instance), NullLogger<CertificationAuthorityReachabilityMonitor>.Instance, TimeProvider.System);
    private readonly DiscoveredCertificationAuthorityCatalog _catalog;

    public DiscoveredCertificationAuthorityCatalogTests()
    {
        _catalog = new DiscoveredCertificationAuthorityCatalog(
            _directory,
            new FakeEnrollmentIdentityToken(),
            _requestAgentCertificates,
            _keySupport,
            _answers,
            _clock,
            _audit,
            _correlation,
            NullLogger<DiscoveredCertificationAuthorityCatalog>.Instance);
    }

    private void Publish(string certificationAuthority, params string[] templates) =>
        Publish(certificationAuthority, Sddl.GrantingEnrollToAuthenticatedUsers(), templates);

    /// <summary>A Certification Authority whose own object carries the given security descriptor, or none.</summary>
    private void Publish(string certificationAuthority, byte[]? securityDescriptor, params string[] templates) =>
        _directory.EnrollmentServices.Add(new EnrollmentServiceEntry(certificationAuthority, templates, securityDescriptor));

    /// <summary>Changes what the Certification Authority's object says, the way the CA writes its security to the directory when it changes.</summary>
    private void Rewrite(string certificationAuthority, byte[]? securityDescriptor)
    {
        int index = _directory.EnrollmentServices.FindIndex(entry => entry.CommonName == certificationAuthority);
        _directory.EnrollmentServices[index] = _directory.EnrollmentServices[index] with { SecurityDescriptor = securityDescriptor };
    }

    private void Template(
        string name = TemplateName,
        int nameFlags = EnrolleeSuppliesSubject,
        int enrollmentFlags = 0,
        byte[]? securityDescriptor = null,
        bool withoutSecurityDescriptor = false,
        int revision = 100,
        byte[]? overlapPeriod = null,
        bool withoutOverlapPeriod = false,
        int schemaVersion = 4,
        int requestAgentSignatureCount = 0,
        int privateKeyFlags = 0,
        IReadOnlyList<string>? requestAgentApplicationPolicies = null,
        string displayName = "ACME Web Server",
        int flags = 0,
        IReadOnlyList<string>? extendedKeyUsages = null,
        int minimumKeySize = 2048,
        IReadOnlyList<string>? supersededTemplates = null,
        string? oid = null,
        byte[]? expirationPeriod = null,
        bool withoutExpirationPeriod = false) =>
        _directory.CertificateTemplates.Add(new CertificateTemplateEntry(
            name,
            oid ?? TestOids.For(name),
            displayName,
            flags,
            nameFlags,
            enrollmentFlags,
            revision,
            withoutOverlapPeriod ? null : overlapPeriod ?? s_sixWeeks,
            withoutSecurityDescriptor ? null : securityDescriptor ?? Sddl.GrantingEnrollTo(FakeEnrollmentIdentityToken.Sid),
            schemaVersion,
            requestAgentSignatureCount,
            privateKeyFlags,
            requestAgentApplicationPolicies ?? [PropertySet("RSA")],
            [],
            extendedKeyUsages ?? [ServerAuthentication],
            minimumKeySize,
            supersededTemplates ?? [],
            withoutExpirationPeriod ? null : expirationPeriod ?? s_oneYear));

    private CertificateTemplate Single() => Assert.Single(Assert.Single(_catalog.CertificationAuthorities).CertificateTemplates);

    private Task RefreshAsync() => _catalog.RefreshAsync(TestContext.Current.CancellationToken);

    /// <summary>The PKI_PERIOD encoding: eight little-endian bytes of the duration in 100-nanosecond intervals, negated.</summary>
    private static byte[] PkiPeriodBytes(TimeSpan period)
    {
        byte[] value = new byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteInt64LittleEndian(value, -period.Ticks);

        return value;
    }

    [Fact]
    public void Serves_nothing_before_the_first_refresh()
    {
        Assert.Empty(_catalog.CertificationAuthorities);
        Assert.Null(_catalog.LastRefreshedAt);
        Assert.Null(_catalog.LastAttemptedAt);
        Assert.Null(_catalog.EnrollmentIdentityAccount);
        Assert.Null(_catalog.EnrollmentIdentitySid);
    }

    private const string MachineAccountSid = "S-1-5-21-1000-2000-3000-1234";
    private const string DomainComputersSid = "S-1-5-21-1000-2000-3000-515";

    /// <summary>The machine account as the directory sees a host bound as the Application Pool Identity, a member of Domain Computers.</summary>
    private static DirectoryPrincipal MachineAccount() =>
        new(@"CONTOSO\ACME01$", new SecurityIdentifier(MachineAccountSid), [new SecurityIdentifier(DomainComputersSid)]);

    [Fact]
    public async Task Enroll_is_checked_as_the_directory_sees_the_Enrollment_Identity_rather_than_as_the_process_token()
    {
        // The process token of a host running as the Application Pool Identity names a virtual
        // account; the directory and the Certification Authority see the machine account. A grant
        // to a group the machine account is in — which the process token never carries — counts.
        _directory.EnrollmentIdentity = MachineAccount();
        Publish(CaName, TemplateName);
        Template(securityDescriptor: Sddl.GrantingEnrollTo(DomainComputersSid));

        await RefreshAsync();

        Assert.True(Single().EnrollPermitted);
        Assert.Equal(@"CONTOSO\ACME01$", _catalog.EnrollmentIdentityAccount);
        Assert.Equal(MachineAccountSid, _catalog.EnrollmentIdentitySid);
    }

    [Fact]
    public async Task A_grant_to_the_process_token_alone_does_not_count_once_the_directory_has_said_who_the_Enrollment_Identity_is()
    {
        _directory.EnrollmentIdentity = MachineAccount();
        Publish(CaName, TemplateName);
        Template(securityDescriptor: Sddl.GrantingEnrollTo(FakeEnrollmentIdentityToken.Sid));

        await RefreshAsync();

        Assert.False(Single().EnrollPermitted);
    }

    [Theory]
    [InlineData("S-1-1-0")]
    [InlineData("S-1-5-11")]
    [InlineData("S-1-5-2")]
    [InlineData("S-1-5-15")]
    public async Task A_grant_to_a_SID_every_network_logon_carries_counts_as_it_would_at_the_Certification_Authority(string sid)
    {
        // Everyone, Authenticated Users, Network and This Organization are in the token a domain
        // controller builds for the machine account's logon, and tokenGroups does not list them.
        _directory.EnrollmentIdentity = MachineAccount();
        Publish(CaName, TemplateName);
        Template(securityDescriptor: Sddl.GrantingEnrollTo(sid));

        await RefreshAsync();

        Assert.True(Single().EnrollPermitted);
    }

    [Fact]
    public async Task When_the_directory_cannot_say_who_the_Enrollment_Identity_is_the_process_token_stands_in()
    {
        // Right for a gMSA or a domain user, whose logon token carries their groups; wrong for the
        // Application Pool Identity, which is why it is logged as an error and reported as absent.
        _directory.EnrollmentIdentityUnresolved = "The server does not support the Who am I operation.";
        Publish(CaName, TemplateName);
        Template(securityDescriptor: Sddl.GrantingEnrollTo(FakeEnrollmentIdentityToken.Sid));

        await RefreshAsync();

        Assert.True(Single().EnrollPermitted);
        Assert.Null(_catalog.EnrollmentIdentityAccount);
        Assert.Null(_catalog.EnrollmentIdentitySid);
    }

    [Fact]
    public async Task The_Enrollment_Identity_the_directory_named_is_kept_across_refreshes_that_name_it_again()
    {
        _directory.EnrollmentIdentity = MachineAccount();
        Publish(CaName, TemplateName);
        Template(securityDescriptor: Sddl.GrantingEnrollTo(MachineAccountSid));

        await RefreshAsync();
        await RefreshAsync();

        Assert.True(Single().EnrollPermitted);
        Assert.Equal(@"CONTOSO\ACME01$", _catalog.EnrollmentIdentityAccount);
    }

    [Fact]
    public async Task Reflects_a_Certificate_Template_a_Certification_Authority_publishes()
    {
        Publish(CaName, TemplateName);
        Template();

        await RefreshAsync();

        CertificationAuthority certificationAuthority = Assert.Single(_catalog.CertificationAuthorities);
        Assert.Equal(CaName, certificationAuthority.Name);
        CertificateTemplate template = Assert.Single(certificationAuthority.CertificateTemplates);
        Assert.Equal(TemplateName, template.Name);
        Assert.Equal("ACME Web Server", template.DisplayName);
        Assert.True(template.EnrollPermitted);
        Assert.True(template.IsOfflineTemplate);
        Assert.False(template.RequiresManagerApproval);
        Assert.Equal(100, template.MajorRevision);
        Assert.Equal(TimeSpan.FromDays(42), template.OverlapPeriod);
        Assert.Equal(4, template.SchemaVersion);
        Assert.False(template.UsesLegacyProvider);
        Assert.False(template.IsCertificationAuthorityTemplate);
        Assert.Equal([ServerAuthentication], template.ExtendedKeyUsages);
        Assert.Equal(new TemplateKeyRequirement("RSA", KeyAlgorithm.Rsa, 2048, VerifiableOnThisHost: true), template.Key);
        Assert.Equal(RequestAgentSignatureRequirement.None, template.RequestAgentSignature);
        Assert.Null(Servability.TemplateDefectOf(template));
        Assert.Equal(_clock.GetUtcNow(), _catalog.LastRefreshedAt);
    }

    [Fact]
    public async Task Reads_the_overlap_period_the_Renewal_Window_derives_from()
    {
        Publish(CaName, TemplateName);
        Template(overlapPeriod: PkiPeriodBytes(TimeSpan.FromDays(90)));

        await RefreshAsync();

        Assert.Equal(TimeSpan.FromDays(90), _catalog.CertificationAuthorities[0].CertificateTemplates[0].OverlapPeriod);
    }

    [Fact]
    public async Task Serves_a_template_without_a_usable_overlap_period_with_none_rather_than_skipping_it()
    {
        // The overlap period governs renewal advice only; issuance is unaffected, so the template
        // stays Servable and the renewal side falls back to the hours before expiry, treating the
        // Renewal Period as zero. The template itself says it has none, which a zero is not.
        Publish(CaName, TemplateName);
        Template(withoutOverlapPeriod: true);

        await RefreshAsync();

        CertificateTemplate template = Single();
        Assert.Null(template.OverlapPeriod);
        Assert.Equal(TimeSpan.Zero, template.RenewalPeriod);
        Assert.True(template.EnrollPermitted);
    }

    [Fact]
    public async Task Reads_the_validity_period_out_of_the_lab_sample_value()
    {
        // pKIExpirationPeriod:: AEAepOhl+v8= as a lab export of the sibling project shows it: five years.
        Publish(CaName, TemplateName);
        Template(expirationPeriod: Convert.FromBase64String("AEAepOhl+v8="));

        await RefreshAsync();

        Assert.Equal(TimeSpan.FromDays(1825), Single().ValidityPeriod);
    }

    [Fact]
    public async Task Serves_a_template_without_a_validity_period_with_none_rather_than_skipping_it()
    {
        Publish(CaName, TemplateName);
        Template(withoutExpirationPeriod: true);

        await RefreshAsync();

        CertificateTemplate template = Single();
        Assert.Null(template.ValidityPeriod);
        Assert.True(template.EnrollPermitted);
    }

    [Theory]
    [InlineData(new byte[] { 1, 2, 3 })]
    [InlineData(new byte[] { 0, 0, 0, 0, 0, 0, 0, 0 })]
    [InlineData(new byte[] { 1, 0, 0, 0, 0, 0, 0, 0 })]
    public async Task A_validity_period_that_cannot_be_decoded_or_is_not_positive_is_left_out(byte[] value)
    {
        Publish(CaName, TemplateName);
        Template(expirationPeriod: value);

        await RefreshAsync();

        Assert.Null(Single().ValidityPeriod);
    }

    [Theory]
    [InlineData("RSA", KeyAlgorithm.Rsa, 2048)]
    [InlineData("ECDSA_P256", KeyAlgorithm.EcdsaP256, 256)]
    [InlineData("ECDH_P256", KeyAlgorithm.EcdsaP256, 256)]
    [InlineData("ML-DSA:44", KeyAlgorithm.MlDsa44, 10496)]
    public async Task Reads_the_key_algorithm_out_of_the_property_set_and_the_minimum_key_size_beside_it(
        string stated,
        KeyAlgorithm expected,
        int minimumKeySize)
    {
        // The three shapes a lab export of console-made templates shows: RSA, an ECC template
        // (which the console writes as ECDH when its purpose is signature and encryption), and
        // ML-DSA with the public key's bit length as its minimum size.
        Publish(CaName, TemplateName);
        Template(requestAgentApplicationPolicies: [PropertySet(stated)], minimumKeySize: minimumKeySize);

        await RefreshAsync();

        Assert.Equal(new TemplateKeyRequirement(stated, expected, minimumKeySize, VerifiableOnThisHost: true), Single().Key);
    }

    [Fact]
    public async Task An_ML_DSA_template_is_marked_unverifiable_on_a_host_whose_CNG_cannot()
    {
        _keySupport.Unverifiable.Add(KeyAlgorithm.MlDsa65);
        Publish(CaName, TemplateName);
        Template(requestAgentApplicationPolicies: [PropertySet("ML-DSA:65")], minimumKeySize: 15616);

        await RefreshAsync();

        Assert.False(Single().Key.VerifiableOnThisHost);
        Assert.Equal(ServabilityDefect.KeyAlgorithmNotVerifiableOnHost, Servability.TemplateDefectOf(Single()));
    }

    [Fact]
    public async Task A_template_stating_an_algorithm_no_CSR_can_carry_is_carried_with_the_name_it_states()
    {
        Publish(CaName, TemplateName);
        Template(requestAgentApplicationPolicies: [PropertySet("DH")]);

        await RefreshAsync();

        Assert.Equal(new TemplateKeyRequirement("DH", null, 2048, VerifiableOnThisHost: true), Single().Key);
        Assert.Equal(ServabilityDefect.KeyAlgorithmUnsupported, Servability.TemplateDefectOf(Single()));
    }

    [Fact]
    public async Task A_property_set_without_the_algorithm_leaves_the_template_out_of_the_view()
    {
        // The console states the algorithm in every property set it writes, so one stating none
        // is a corrupted object, not a configuration (ADR 0115).
        Publish(CaName, TemplateName);
        Template(requestAgentApplicationPolicies: ["msPKI-Hash-Algorithm`PZPWSTR`SHA256`"]);

        await RefreshAsync();

        Assert.Empty(Assert.Single(_catalog.CertificationAuthorities).CertificateTemplates);
    }

    [Fact]
    public async Task A_property_set_that_cannot_be_read_leaves_the_template_out_of_the_view()
    {
        // Three segments per property, or nothing is trusted: the key algorithm would otherwise be
        // read from a value that might not be one.
        Publish(CaName, TemplateName);
        Template(requestAgentApplicationPolicies: ["msPKI-Asymmetric-Algorithm`PZPWSTR`RSA`msPKI-Hash-Algorithm`"]);

        await RefreshAsync();

        Assert.Empty(Assert.Single(_catalog.CertificationAuthorities).CertificateTemplates);
    }

    [Fact]
    public async Task An_older_template_states_no_algorithm_because_its_attribute_is_a_plain_list()
    {
        Publish(CaName, TemplateName);
        Template(schemaVersion: 2, requestAgentApplicationPolicies: []);

        await RefreshAsync();

        Assert.Equal(2, Single().SchemaVersion);
        Assert.Equal(string.Empty, Single().Key.StatedAlgorithm);
        Assert.Equal(ServabilityDefect.TemplateSchemaVersionUnsupported, Servability.TemplateDefectOf(Single()));
    }

    [Fact]
    public async Task Reads_the_legacy_provider_bit_which_a_version_4_template_may_carry()
    {
        Publish(CaName, TemplateName);
        Template(privateKeyFlags: UseLegacyProvider, requestAgentApplicationPolicies: []);

        await RefreshAsync();

        Assert.True(Single().UsesLegacyProvider);
        Assert.Equal(ServabilityDefect.LegacyProviderTemplate, Servability.TemplateDefectOf(Single()));
    }

    [Theory]
    [InlineData(IsCa)]
    [InlineData(IsCrossCa)]
    public async Task Reads_the_CA_template_bits_out_of_flags(int bit)
    {
        Publish(CaName, TemplateName);
        Template(flags: 0x20241 | bit);

        await RefreshAsync();

        Assert.True(Single().IsCertificationAuthorityTemplate);
    }

    [Fact]
    public async Task Reads_the_extended_key_usages_and_an_absent_display_name()
    {
        Publish(CaName, TemplateName);
        Template(displayName: string.Empty, extendedKeyUsages: [ServerAuthentication, "1.3.6.1.5.5.7.3.2"]);

        await RefreshAsync();

        Assert.Equal(string.Empty, Single().DisplayName);
        Assert.Equal(new HashSet<string> { ServerAuthentication, "1.3.6.1.5.5.7.3.2" }, Single().ExtendedKeyUsages);
    }

    [Fact]
    public async Task Reads_the_Superseded_Templates_list_and_resolves_its_names_to_the_templates_OIDs()
    {
        // The Superseded Templates tab writes each replaced template's cn, compared
        // case-insensitively as a cn is (ADR 0062), and resolved here to what identifies the
        // template (ADR 0063). A name no template
        // carries, and one whose template has no OID, are passed over.
        Publish(CaName, TemplateName);
        Template(supersededTemplates: ["acmewebserverold", "LegacyWebServer", "Deleted", "NoOid"]);
        Template(name: "AcmeWebServerOld");
        Template(name: "LegacyWebServer");
        Template(name: "NoOid", oid: string.Empty);

        await RefreshAsync();

        Assert.Equal(
            [TestOids.For("AcmeWebServerOld"), TestOids.For("LegacyWebServer")],
            Single().SupersededTemplates.Order(StringComparer.Ordinal));
        Assert.True(Single().Supersedes(TestOids.For("AcmeWebServerOld")));
    }

    [Fact]
    public async Task Reads_the_OID_that_identifies_the_template()
    {
        Publish(CaName, TemplateName);
        Template(oid: " 1.3.6.1.4.1.311.21.8.4.5 ");

        await RefreshAsync();

        Assert.Equal("1.3.6.1.4.1.311.21.8.4.5", Single().Oid);
        Assert.True(Single().IsIdentifiable);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not an oid")]
    [InlineData("1.3.6.1.4.1.311.21.8.1.2.3.4.5.6.7.8.9.10.11.12.13.14.15.16.17.18.19.20.21.22.23.24.25.26.27.28.29.30.31.32.33.34.35.36.37.38.39.40.41.42.43")]
    public async Task A_template_whose_OID_is_missing_malformed_or_too_long_is_left_out_of_the_view(string oid)
    {
        // Only a hand edit leaves a template so; it is skipped and logged, not reported (ADR 0115).
        Publish(CaName, TemplateName, "Other");
        Template(oid: oid);
        Template(name: "Other");

        await RefreshAsync();

        Assert.Equal("Other", Single().Name);
        Assert.Null(Servability.TemplateDefectOf(Single()));
    }

    [Fact]
    public async Task A_template_whose_OID_is_exactly_as_long_as_the_view_carries_is_in_it()
    {
        string oid = "1.3.6.1.4.1.311.21.8" + string.Concat(Enumerable.Repeat(".1", 54));
        Publish(CaName, TemplateName);
        Template(oid: oid);

        await RefreshAsync();

        Assert.Equal(CertificateTemplate.MaximumOidLength, oid.Length);
        Assert.Equal(oid, Single().Oid);
        Assert.True(Single().IsIdentifiable);
    }

    [Fact]
    public async Task Two_templates_carrying_the_same_OID_are_both_refused()
    {
        // An import of a copied object leaves both with one OID; an Issuance Record could not say
        // which of them its certificate came from (ADR 0063).
        Publish(CaName, TemplateName, "Copy", "Other");
        Template(oid: "1.3.6.1.4.1.311.21.8.4.5");
        Template(name: "Copy", oid: "1.3.6.1.4.1.311.21.8.4.5");
        Template(name: "Other");

        await RefreshAsync();

        IReadOnlyList<CertificateTemplate> templates = Assert.Single(_catalog.CertificationAuthorities).CertificateTemplates;
        Assert.Equal(
            [ServabilityDefect.CertificateTemplateOidShared, ServabilityDefect.CertificateTemplateOidShared, null],
            templates.Select(Servability.TemplateDefectOf));
    }

    [Fact]
    public async Task A_template_without_a_Superseded_Templates_list_supersedes_nothing()
    {
        Publish(CaName, TemplateName);
        Template();

        await RefreshAsync();

        Assert.Empty(Single().SupersededTemplates);
    }

    [Fact]
    public async Task Reads_the_Enroll_permission_from_the_security_descriptor()
    {
        Publish(CaName, TemplateName);
        Template(securityDescriptor: Sddl.GrantingEnrollToNobody());

        await RefreshAsync();

        Assert.False(_catalog.CertificationAuthorities[0].CertificateTemplates[0].EnrollPermitted);
    }

    [Fact]
    public async Task Reads_the_Certification_Authoritys_own_Enroll_permission_from_its_object_as_the_directory_sees_the_Enrollment_Identity()
    {
        // The CA writes its "Request Certificates" permission to its directory object, with the
        // same right GUID a template uses, and the Certification Authority would evaluate it for the
        // network logon: a grant to a group the machine account is in counts (ADR 0054, ADR 0061).
        _directory.EnrollmentIdentity = MachineAccount();
        Publish(CaName, Sddl.GrantingEnrollTo(DomainComputersSid), TemplateName);
        Publish("FABRIKAM-CA", Sddl.GrantingEnrollTo(FakeEnrollmentIdentityToken.Sid), TemplateName);
        Template(securityDescriptor: Sddl.GrantingEnrollTo(DomainComputersSid));

        await RefreshAsync();

        Assert.True(_catalog.CertificationAuthorities[0].EnrollPermitted);
        Assert.False(_catalog.CertificationAuthorities[1].EnrollPermitted);
    }

    [Fact]
    public async Task A_Certification_Authority_granting_Enroll_to_nobody_is_carried_with_its_templates_and_lets_none_of_them_be_served()
    {
        // Maintenance mode. The templates stay in the view, so that the Readiness Report can say
        // of each one that the CA is what stops it.
        Publish(CaName, Sddl.GrantingEnrollToNobody(), TemplateName);
        Template();

        await RefreshAsync();

        CertificationAuthority certificationAuthority = Assert.Single(_catalog.CertificationAuthorities);
        Assert.False(certificationAuthority.EnrollPermitted);
        Assert.True(Single().EnrollPermitted);
        Assert.Equal(ServabilityDefect.CertificationAuthorityEnrollPermissionMissing, Servability.DefectOf(certificationAuthority, Single()));
    }

    [Fact]
    public async Task A_Certification_Authority_whose_security_descriptor_was_not_returned_is_not_assumed_to_grant()
    {
        Publish(CaName, securityDescriptor: null, TemplateName);
        Template();

        await RefreshAsync();

        Assert.False(Assert.Single(_catalog.CertificationAuthorities).EnrollPermitted);
        Assert.True(Single().EnrollPermitted);
    }

    [Fact]
    public async Task A_Certification_Authority_whose_security_descriptor_cannot_be_parsed_is_not_assumed_to_grant()
    {
        Publish(CaName, [0x01, 0x02, 0x03], TemplateName);
        Template();

        await RefreshAsync();

        Assert.False(Assert.Single(_catalog.CertificationAuthorities).EnrollPermitted);
    }

    [Fact]
    public async Task A_Certification_Authority_entering_and_leaving_maintenance_mode_is_an_Audit_Event_per_Published_Template_each_way()
    {
        // One change on the CA, one 4001 per template it was serving, and one 4000 each when it
        // comes back; a CA arriving in or leaving maintenance between refreshes, and one whose
        // permission does not change, are the other paths the Diagnostic Log line takes.
        Publish(CaName, TemplateName, "Second");
        Template();
        Template(name: "Second");
        await RefreshAsync();

        Rewrite(CaName, Sddl.GrantingEnrollToNobody());
        Publish("FABRIKAM-CA", Sddl.GrantingEnrollToNobody());
        Publish("NORTHWIND-CA");
        await RefreshAsync();
        await RefreshAsync();
        Rewrite(CaName, Sddl.GrantingEnrollToAuthenticatedUsers());
        await RefreshAsync();

        Assert.Equal(
            [
                (AuditEvents.PublishedTemplateServable.Id, "AcmeWebServer", null),
                (AuditEvents.PublishedTemplateServable.Id, "Second", null),
                (AuditEvents.PublishedTemplateNotServable.Id, "AcmeWebServer", "CertificationAuthorityEnrollPermissionMissing"),
                (AuditEvents.PublishedTemplateNotServable.Id, "Second", "CertificationAuthorityEnrollPermissionMissing"),
                (AuditEvents.PublishedTemplateServable.Id, "AcmeWebServer", null),
                (AuditEvents.PublishedTemplateServable.Id, "Second", null),
            ],
            _audit.Written.Select(written => (
                written.Id,
                written.Field(AuditFieldNames.CertificateTemplate),
                written.Id == AuditEvents.PublishedTemplateNotServable.Id ? written.Field(AuditFieldNames.Reason) : null)));
    }

    [Fact]
    public async Task A_Certification_Authority_that_Refuses_while_its_directory_copy_grants_is_judged_and_audited_at_once()
    {
        // The CA's own answer arrives between refreshes; Servability changes then, not at the
        // next refresh, and changes back when it answers otherwise (ADR 0061).
        Publish(CaName, TemplateName);
        Template();
        await RefreshAsync();

        _answers.MarkRefused(CaName, _clock.GetUtcNow(), "Denied.");

        CertificationAuthority refused = Assert.Single(_catalog.CertificationAuthorities);
        Assert.True(refused.EnrollPermitted);
        Assert.True(refused.Refused);
        Assert.Equal(ServabilityDefect.CertificationAuthorityEnrollPermissionMissing, Servability.DefectOf(refused, Single()));

        // A refresh in the meantime keeps the answer laid over the new view.
        await RefreshAsync();
        Assert.True(Assert.Single(_catalog.CertificationAuthorities).Refused);

        _answers.Record([CertificationAuthorityReachability.Reached(CaName, _clock.GetUtcNow(), [TemplateName], loaded: null)], _clock.GetUtcNow());

        Assert.False(Assert.Single(_catalog.CertificationAuthorities).Refused);
        Assert.Equal(
            [
                (AuditEvents.PublishedTemplateServable.Id, null),
                (AuditEvents.PublishedTemplateNotServable.Id, "CertificationAuthorityEnrollPermissionMissing"),
                (AuditEvents.PublishedTemplateServable.Id, null),
            ],
            _audit.Written.Select(written => (
                written.Id,
                written.Id == AuditEvents.PublishedTemplateNotServable.Id ? written.Field(AuditFieldNames.Reason) : null)));
    }

    [Fact]
    public async Task A_template_the_Certification_Authority_has_not_loaded_ceases_to_be_Servable_with_its_own_defect()
    {
        Publish(CaName, TemplateName, "Second");
        Template();
        Template(name: "Second");
        await RefreshAsync();

        _answers.Record(
            [CertificationAuthorityReachability.Reached(CaName, _clock.GetUtcNow(), [TestOids.For(TemplateName), TestOids.For("Second")], new HashSet<string>([TestOids.For("Second")], StringComparer.Ordinal))],
            _clock.GetUtcNow());

        AuditEvent ceased = Assert.Single(_audit.Written, written => written.Id == AuditEvents.PublishedTemplateNotServable.Id);
        Assert.Equal(TemplateName, ceased.Field(AuditFieldNames.CertificateTemplate));
        Assert.Equal(TestOids.For(TemplateName), ceased.Field(AuditFieldNames.CertificateTemplateOid));
        Assert.Equal("CertificateTemplateNotLoadedByCertificationAuthority", ceased.Field(AuditFieldNames.Reason));
    }

    [Fact]
    public async Task An_answer_that_changes_nothing_audits_nothing()
    {
        Publish(CaName, TemplateName);
        Template();
        await RefreshAsync();
        int written = _audit.Written.Count;

        _answers.Record([CertificationAuthorityReachability.Reached(CaName, _clock.GetUtcNow(), [TemplateName], loaded: null)], _clock.GetUtcNow());
        _answers.MarkUnreachable(CaName, _clock.GetUtcNow(), "The RPC server is unavailable.");

        Assert.Equal(written, _audit.Written.Count);
        Assert.Equal(_clock.GetUtcNow(), _catalog.LastRefreshedAt);
    }

    [Fact]
    public void A_catalog_without_its_answers_is_refused()
    {
        Assert.Throws<ArgumentNullException>(() => new DiscoveredCertificationAuthorityCatalog(
            _directory,
            new FakeEnrollmentIdentityToken(),
            _requestAgentCertificates,
            _keySupport,
            null!,
            _clock,
            _audit,
            _correlation,
            NullLogger<DiscoveredCertificationAuthorityCatalog>.Instance));
    }

    [Fact]
    public async Task Reads_Offline_Template_from_the_certificate_name_flags()
    {
        Publish(CaName, TemplateName);
        Template(nameFlags: 0);

        await RefreshAsync();

        Assert.False(_catalog.CertificationAuthorities[0].CertificateTemplates[0].IsOfflineTemplate);
    }

    [Fact]
    public async Task Reads_manager_approval_from_the_enrollment_flags()
    {
        Publish(CaName, TemplateName);
        Template(enrollmentFlags: PendAllRequests);

        await RefreshAsync();

        Assert.True(_catalog.CertificationAuthorities[0].CertificateTemplates[0].RequiresManagerApproval);
    }

    [Fact]
    public async Task Looks_at_only_the_flag_bit_in_question()
    {
        // Other bits in the same attributes describe things servability does not depend on.
        Publish(CaName, TemplateName);
        Template(nameFlags: unchecked((int)0x80000000), enrollmentFlags: 0x1);

        await RefreshAsync();

        CertificateTemplate template = _catalog.CertificationAuthorities[0].CertificateTemplates[0];
        Assert.False(template.IsOfflineTemplate);
        Assert.False(template.RequiresManagerApproval);
        Assert.False(template.ExistingCertificateSuppliesSubject);
    }

    [Fact]
    public async Task Reads_renewal_from_the_existing_certificates_names_from_the_certificate_name_flags()
    {
        // CT_FLAG_OLD_CERT_SUPPLIES_SUBJECT_AND_ALT_NAME, [MS-CRTD] 2.28 (ADR 0123).
        Publish(CaName, TemplateName);
        Template(nameFlags: EnrolleeSuppliesSubject | 0x8);

        await RefreshAsync();

        CertificateTemplate template = Single();
        Assert.True(template.ExistingCertificateSuppliesSubject);
        Assert.False(template.AutoenrollPermitted);
        Assert.Equal(ServabilityDefect.ExistingCertificateSuppliesSubject, Servability.TemplateDefectOf(template));
    }

    private const string AutoenrollRight = "a05b8cc2-17bc-4802-a710-e7c15ab866a2";

    [Theory]
    [InlineData($"(OA;;CR;0e10c968-78fb-11d2-90d4-00c04f79dc55;;{MachineAccountSid})(OA;;CR;{AutoenrollRight};;{MachineAccountSid})")]
    [InlineData($"(OA;;CR;0e10c968-78fb-11d2-90d4-00c04f79dc55;;{MachineAccountSid})(OA;;CR;{AutoenrollRight};;{DomainComputersSid})")]
    [InlineData($"(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;{DomainComputersSid})")]
    public async Task A_template_the_Enrollment_Identity_may_autoenroll_on_is_not_Servable(string dacl)
    {
        // Directly, through a group as the directory expands it, or through Full Control, which
        // carries every extended right (ADR 0123).
        _directory.EnrollmentIdentity = MachineAccount();
        Publish(CaName, TemplateName);
        Template(securityDescriptor: Sddl.Bytes("O:BAG:BAD:" + dacl));

        await RefreshAsync();

        CertificateTemplate template = Single();
        Assert.True(template.EnrollPermitted);
        Assert.True(template.AutoenrollPermitted);
        Assert.Equal(ServabilityDefect.AutoenrollPermissionGranted, Servability.TemplateDefectOf(template));
    }

    [Fact]
    public async Task A_deny_of_Autoenroll_before_its_allow_leaves_the_template_Servable()
    {
        _directory.EnrollmentIdentity = MachineAccount();
        Publish(CaName, TemplateName);
        Template(securityDescriptor: Sddl.Bytes(
            $"O:BAG:BAD:(OD;;CR;{AutoenrollRight};;{MachineAccountSid})(OA;;CR;0e10c968-78fb-11d2-90d4-00c04f79dc55;;{MachineAccountSid})(OA;;CR;{AutoenrollRight};;{DomainComputersSid})"));

        await RefreshAsync();

        CertificateTemplate template = Single();
        Assert.False(template.AutoenrollPermitted);
        Assert.Null(Servability.TemplateDefectOf(template));
    }

    [Fact]
    public async Task Autoenroll_granted_to_someone_else_leaves_the_template_Servable()
    {
        _directory.EnrollmentIdentity = MachineAccount();
        Publish(CaName, TemplateName);
        Template(securityDescriptor: Sddl.Bytes(
            $"O:BAG:BAD:(OA;;CR;0e10c968-78fb-11d2-90d4-00c04f79dc55;;{MachineAccountSid})(OA;;CR;{AutoenrollRight};;S-1-5-21-9000-9000-9000-1234)"));

        await RefreshAsync();

        CertificateTemplate template = Single();
        Assert.False(template.AutoenrollPermitted);
        Assert.Null(Servability.TemplateDefectOf(template));
    }

    [Fact]
    public async Task The_ACME_Servers_own_HTTPS_template_as_the_guide_describes_it_is_not_Servable_without_its_manager_approval()
    {
        // preparing-the-environment.md: Supply in the request, the existing certificate's names on
        // renewal, Read and Enroll for the host's computer account, which under
        // ApplicationPoolIdentity is the Enrollment Identity; here without the manager approval.
        _directory.EnrollmentIdentity = MachineAccount();
        Publish(CaName, "AcmeHostHttps");
        Template(
            name: "AcmeHostHttps",
            nameFlags: EnrolleeSuppliesSubject | 0x8,
            securityDescriptor: Sddl.Bytes($"O:BAG:BAD:(A;;LCRPLORC;;;{MachineAccountSid})(OA;;CR;0e10c968-78fb-11d2-90d4-00c04f79dc55;;{MachineAccountSid})"));

        await RefreshAsync();

        CertificateTemplate template = Single();
        Assert.True(template.EnrollPermitted);
        Assert.False(template.RequiresManagerApproval);
        Assert.Equal(ServabilityDefect.ExistingCertificateSuppliesSubject, Servability.TemplateDefectOf(template));
    }

    [Fact]
    public async Task Names_a_Certificate_Template_by_the_cn_of_its_own_object()
    {
        // A Certification Authority lists its templates by cn, matched case-insensitively; the
        // catalog carries the spelling from the template object, so each template has one name.
        Publish(CaName, "acmewebserver");
        Template();

        await RefreshAsync();

        Assert.Equal(TemplateName, _catalog.CertificationAuthorities[0].CertificateTemplates[0].Name);
    }

    [Fact]
    public async Task Lists_a_Certification_Authority_that_publishes_nothing()
    {
        Publish(CaName);

        await RefreshAsync();

        Assert.Empty(Assert.Single(_catalog.CertificationAuthorities).CertificateTemplates);
    }

    [Fact]
    public async Task Offers_each_Certification_Authority_only_the_templates_it_publishes()
    {
        Publish(CaName, TemplateName);
        Publish("FABRIKAM-ISSUING-CA", "AcmeCodeSigning");
        Template(TemplateName);
        Template("AcmeCodeSigning");

        await RefreshAsync();

        Assert.Equal([TemplateName], _catalog.CertificationAuthorities[0].CertificateTemplates.Select(t => t.Name));
        Assert.Equal(["AcmeCodeSigning"], _catalog.CertificationAuthorities[1].CertificateTemplates.Select(t => t.Name));
    }

    [Fact]
    public async Task Skips_a_published_template_that_has_no_object_in_the_directory()
    {
        Publish(CaName, "Retired", TemplateName);
        Template();

        await RefreshAsync();

        Assert.Equal([TemplateName], _catalog.CertificationAuthorities[0].CertificateTemplates.Select(t => t.Name));
    }

    [Fact]
    public async Task Skips_a_template_whose_security_descriptor_was_not_returned_rather_than_assuming_it_enrollable()
    {
        Publish(CaName, TemplateName, "AcmeCodeSigning");
        Template(withoutSecurityDescriptor: true);
        Template("AcmeCodeSigning");

        await RefreshAsync();

        Assert.Equal(["AcmeCodeSigning"], _catalog.CertificationAuthorities[0].CertificateTemplates.Select(t => t.Name));
    }

    [Fact]
    public async Task Skips_a_template_whose_security_descriptor_cannot_be_parsed()
    {
        Publish(CaName, TemplateName);
        Template(securityDescriptor: [1, 2, 3]);

        await RefreshAsync();

        Assert.Empty(_catalog.CertificationAuthorities[0].CertificateTemplates);
    }

    /// <summary>
    /// A self-relative security descriptor whose DACL holds one access-denied object ACE that
    /// claims an object type GUID but is cut off before it: owner S-1-5-18, then the ACE's 20 bytes
    /// end inside the GUID. The platform's parser runs off the end of it with an
    /// <see cref="IndexOutOfRangeException"/>, not the <see cref="ArgumentException"/> it raises
    /// for most damage.
    /// </summary>
    private static readonly byte[] s_truncatedObjectAce = Convert.FromHexString(
        "010004801400000000000000000000002000000001010000000000051200000002001C000100000006001400FD010F0001010000000000050BCA0000");

    [Fact]
    public async Task Skips_a_template_whose_security_descriptor_has_a_truncated_object_ACE_and_serves_the_others()
    {
        Publish(CaName, TemplateName, "AcmeCodeSigning");
        Template(securityDescriptor: s_truncatedObjectAce);
        Template("AcmeCodeSigning");

        await RefreshAsync();

        Assert.Equal(["AcmeCodeSigning"], _catalog.CertificationAuthorities[0].CertificateTemplates.Select(t => t.Name));
        Assert.Equal(_clock.GetUtcNow(), _catalog.LastRefreshedAt);
    }

    [Fact]
    public async Task A_Certification_Authority_whose_security_descriptor_has_a_truncated_object_ACE_is_not_assumed_to_grant()
    {
        Publish(CaName, s_truncatedObjectAce, TemplateName);
        Template();

        await RefreshAsync();

        Assert.False(Assert.Single(_catalog.CertificationAuthorities).EnrollPermitted);
        Assert.True(Single().EnrollPermitted);
    }

    /// <summary>
    /// One descriptor for each exception type the platform's parser was seen to raise for damage:
    /// a descriptor too short for its header (<see cref="ArgumentOutOfRangeException"/>), an
    /// access-allowed ACE of eight bytes with no room for its SID (<see cref="ArgumentException"/>),
    /// and the object ACE cut off inside its GUID (<see cref="IndexOutOfRangeException"/>).
    /// </summary>
    public static TheoryData<string> UnreadableSecurityDescriptors =>
    [
        "010203",
        "0100048014000000000000000000000020000000010100000000000512000000020010000100000000000800FFFFFFFF",
        "010004801400000000000000000000002000000001010000000000051200000002001C000100000006001400FD010F0001010000000000050BCA0000",
    ];

    [Theory]
    [MemberData(nameof(UnreadableSecurityDescriptors))]
    public async Task Every_kind_of_unreadable_template_security_descriptor_skips_that_template_alone(string securityDescriptor)
    {
        Publish(CaName, TemplateName, "AcmeCodeSigning");
        Template(securityDescriptor: Convert.FromHexString(securityDescriptor));
        Template("AcmeCodeSigning");

        await RefreshAsync();

        Assert.Equal(["AcmeCodeSigning"], _catalog.CertificationAuthorities[0].CertificateTemplates.Select(t => t.Name));
    }

    [Theory]
    [MemberData(nameof(UnreadableSecurityDescriptors))]
    public async Task Every_kind_of_unreadable_Certification_Authority_security_descriptor_denies_that_Certification_Authority_alone(string securityDescriptor)
    {
        Publish(CaName, Convert.FromHexString(securityDescriptor), TemplateName);
        Publish("CONTOSO-SECOND-CA", TemplateName);
        Template();

        await RefreshAsync();

        Assert.Equal([false, true], _catalog.CertificationAuthorities.Select(certificationAuthority => certificationAuthority.EnrollPermitted));
    }

    [Fact]
    public async Task Keeps_the_last_known_good_view_when_the_directory_cannot_be_read()
    {
        Publish(CaName, TemplateName);
        Template();
        await RefreshAsync();
        DateTimeOffset firstRefresh = _clock.GetUtcNow();

        _clock.Advance(TimeSpan.FromMinutes(5));
        _directory.Failure = new InvalidOperationException("The LDAP server is unavailable.");
        await RefreshAsync();

        Assert.Single(_catalog.CertificationAuthorities);
        Assert.Equal(firstRefresh, _catalog.LastRefreshedAt);
        Assert.Equal(firstRefresh.AddMinutes(5), _catalog.LastAttemptedAt);
    }

    [Fact]
    public async Task Serves_nothing_when_the_directory_cannot_be_read_and_there_is_no_view_yet()
    {
        // Not a startup failure: an application pool that crash-loops during a domain controller
        // outage stays down after it, whereas one that starts empty heals on the next refresh.
        _directory.Failure = new InvalidOperationException("The LDAP server is unavailable.");

        await RefreshAsync();

        Assert.Empty(_catalog.CertificationAuthorities);
        Assert.Null(_catalog.LastRefreshedAt);
        Assert.NotNull(_catalog.LastAttemptedAt);
    }

    [Fact]
    public async Task Propagates_cancellation_rather_than_treating_it_as_an_outage()
    {
        _directory.Failure = new OperationCanceledException();

        await Assert.ThrowsAsync<OperationCanceledException>(RefreshAsync);
    }

    [Fact]
    public async Task Two_Certification_Authorities_of_one_name_cost_the_view_the_second_of_them()
    {
        // The directory does not normally hold two, and nothing addresses one by name from outside
        // any more (ADR 0050), so the view is not refused for it.
        Publish(CaName, TemplateName);
        Publish("contoso-issuing-ca", TemplateName);
        Template();

        await RefreshAsync();

        Assert.Equal(CaName, Assert.Single(_catalog.CertificationAuthorities).Name);
    }

    [Fact]
    public async Task Two_Certificate_Templates_of_one_name_cost_the_view_the_second_of_them()
    {
        Publish(CaName, TemplateName);
        Template(TemplateName, revision: 100);
        Template("acmewebserver", revision: 200);

        await RefreshAsync();

        Assert.Equal(100, Single().MajorRevision);
    }

    [Fact]
    public async Task A_Published_Template_becoming_or_ceasing_to_be_Servable_is_an_Audit_Event_carrying_the_correlation_identifier()
    {
        // ADR 0009: discovery makes a template gaining Enroll reachable over HTTP without anyone
        // touching this server. That is the design working, and a change in attack surface that
        // an incident review will ask about.
        Publish(CaName, TemplateName);
        Template();

        using (_correlation.Begin("startup"))
        {
            await RefreshAsync();
        }

        _directory.CertificateTemplates.Clear();
        Template(nameFlags: 0);
        using (_correlation.Begin("cycle-2"))
        {
            await RefreshAsync();
        }

        Assert.Equal(2, _audit.Written.Count);
        Assert.Equal(AuditEvents.PublishedTemplateServable.Id, _audit.Written[0].Id);
        Assert.Equal("startup", _audit.Written[0].Field(AuditFieldNames.CorrelationId));
        Assert.Equal(CaName, _audit.Written[0].Field(AuditFieldNames.CertificationAuthority));
        Assert.Equal(TemplateName, _audit.Written[0].Field(AuditFieldNames.CertificateTemplate));
        Assert.Equal("100", _audit.Written[0].Field(AuditFieldNames.TemplateRevision));
        Assert.Equal(AuditEvents.PublishedTemplateNotServable.Id, _audit.Written[1].Id);
        Assert.Equal(AuditEventSeverity.Warning, _audit.Written[1].Severity);
        Assert.Equal("cycle-2", _audit.Written[1].Field(AuditFieldNames.CorrelationId));
        Assert.Equal("NotOfflineTemplate", _audit.Written[1].Field(AuditFieldNames.Reason));
    }

    [Fact]
    public async Task An_outage_writes_no_Audit_Event_because_nothing_changed_hands()
    {
        Publish(CaName, TemplateName);
        Template();
        await RefreshAsync();
        _directory.Failure = new InvalidOperationException("The LDAP server is unavailable.");

        await RefreshAsync();

        Assert.Single(_audit.Written);
    }

    [Fact]
    public async Task Replaces_the_view_on_every_successful_refresh()
    {
        Publish(CaName, TemplateName);
        Template();
        await RefreshAsync();

        _directory.EnrollmentServices.Clear();
        await RefreshAsync();

        Assert.Empty(_catalog.CertificationAuthorities);
    }
}
