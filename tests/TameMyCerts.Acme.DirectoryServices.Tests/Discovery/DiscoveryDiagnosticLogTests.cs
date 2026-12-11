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
/// What discovery writes to the Diagnostic Log when the directory holds something it cannot serve,
/// cannot be read, or changes what a Certification Authority lets this ACME Server do: the lines an
/// administrator searches for when a Certificate Template is not offered.
/// </summary>
public sealed class DiscoveryDiagnosticLogTests
{
    private const string CaName = "CONTOSO-ISSUING-CA";
    private const string TemplateName = "AcmeWebServer";

    private readonly FakeActiveDirectoryReader _directory = new();
    private readonly FakeRequestAgentCertificateStore _requestAgentCertificates = new();
    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(2026, 3, 1, 12, 0, 0, TimeSpan.Zero));
    private readonly CertificationAuthorityReachabilityMonitor _answers = new(new FakeAuditSink(), new CorrelationContext(NullLogger<CorrelationContext>.Instance), NullLogger<CertificationAuthorityReachabilityMonitor>.Instance, TimeProvider.System);
    private readonly RecordingLogger<DiscoveredCertificationAuthorityCatalog> _log = new();
    private readonly DiscoveredCertificationAuthorityCatalog _catalog;

    public DiscoveryDiagnosticLogTests()
    {
        _catalog = new DiscoveredCertificationAuthorityCatalog(
            _directory,
            new FakeEnrollmentIdentityToken(),
            _requestAgentCertificates,
            new FakeKeyAlgorithmSupport(),
            _answers,
            _clock,
            new FakeAuditSink(),
            new CorrelationContext(NullLogger<CorrelationContext>.Instance),
            _log);
    }

    private void Publish(string certificationAuthority, byte[]? securityDescriptor, params string[] templates) =>
        _directory.EnrollmentServices.Add(new EnrollmentServiceEntry(certificationAuthority, templates, securityDescriptor));

    private void Rewrite(string certificationAuthority, byte[]? securityDescriptor)
    {
        int index = _directory.EnrollmentServices.FindIndex(entry => entry.CommonName == certificationAuthority);
        _directory.EnrollmentServices[index] = _directory.EnrollmentServices[index] with { SecurityDescriptor = securityDescriptor };
    }

    private void Template(
        string name = TemplateName,
        string? oid = null,
        byte[]? securityDescriptor = null,
        bool withoutSecurityDescriptor = false,
        string applicationPolicies = "msPKI-Asymmetric-Algorithm`PZPWSTR`RSA`msPKI-Hash-Algorithm`PZPWSTR`SHA1`",
        IReadOnlyList<string>? extendedKeyUsages = null) =>
        _directory.CertificateTemplates.Add(new CertificateTemplateEntry(
            name,
            oid ?? TestOids.For(name),
            name,
            Flags: 0,
            CertificateNameFlags: 0x1,
            EnrollmentFlags: 0,
            Revision: 100,
            OverlapPeriod: null,
            withoutSecurityDescriptor ? null : securityDescriptor ?? Sddl.GrantingEnrollTo(FakeEnrollmentIdentityToken.Sid),
            SchemaVersion: 4,
            RequestAgentSignatureCount: 0,
            PrivateKeyFlags: 0,
            RequestAgentApplicationPolicies: [applicationPolicies],
            RequestAgentIssuancePolicies: [],
            ExtendedKeyUsages: extendedKeyUsages ?? ["1.3.6.1.5.5.7.3.1"],
            MinimumKeySize: 2048,
            SupersededTemplates: []));

    private Task RefreshAsync() => _catalog.RefreshAsync(TestContext.Current.CancellationToken);

    /// <summary>The lines written at a level, in order.</summary>
    private List<string> Lines(LogLevel level) =>
        [.. _log.Entries.Where(entry => entry.Level == level).Select(entry => entry.Message)];

    /// <summary>The lines written at a level that mention the text, in order.</summary>
    private List<string> Lines(LogLevel level, string mentioning) =>
        [.. Lines(level).Where(message => message.Contains(mentioning, StringComparison.Ordinal))];

    /// <summary>
    /// The Certification Authority carries the template named Other alone, Servable: the template
    /// skipped beside it is absent from the view, and takes nothing else with it (ADR 0115).
    /// </summary>
    private void AssertOnlyOtherCarried()
    {
        CertificateTemplate other = Assert.Single(Assert.Single(_catalog.CertificationAuthorities).CertificateTemplates);
        Assert.Equal("Other", other.Name);
        Assert.Null(Servability.TemplateDefectOf(other));
    }

    [Fact]
    public async Task A_second_Certificate_Template_of_one_name_is_named_as_skipped()
    {
        Publish(CaName, Sddl.GrantingEnrollToAuthenticatedUsers(), TemplateName);
        Template();
        Template("acmewebserver");

        await RefreshAsync();

        Assert.Equal(
            ["Certificate Template acmewebserver collides with another Certificate Template of the same name, compared case-insensitively. The second one is skipped."],
            Lines(LogLevel.Error, "collides"));
    }

    [Fact]
    public async Task A_second_Certification_Authority_of_one_name_is_named_as_skipped()
    {
        Publish(CaName, Sddl.GrantingEnrollToAuthenticatedUsers());
        Publish("contoso-issuing-ca", Sddl.GrantingEnrollToAuthenticatedUsers());

        await RefreshAsync();

        Assert.Equal(
            ["Certification Authority contoso-issuing-ca collides with another Certification Authority of the same name, compared case-insensitively. The second one is skipped."],
            Lines(LogLevel.Error, "collides"));
    }

    [Fact]
    public async Task Each_Certificate_Template_carrying_an_OID_another_carries_is_named_with_the_OID()
    {
        Publish(CaName, Sddl.GrantingEnrollToAuthenticatedUsers(), TemplateName, "Second");
        Template(oid: "1.3.6.1.4.1.311.21.8.1.2");
        Template("Second", oid: "1.3.6.1.4.1.311.21.8.1.2");

        await RefreshAsync();

        Assert.Equal(
            [
                "Certificate Template AcmeWebServer carries msPKI-Cert-Template-OID 1.3.6.1.4.1.311.21.8.1.2, which another Certificate Template carries too. Neither is served until one of them is given an OID of its own.",
                "Certificate Template Second carries msPKI-Cert-Template-OID 1.3.6.1.4.1.311.21.8.1.2, which another Certificate Template carries too. Neither is served until one of them is given an OID of its own.",
            ],
            Lines(LogLevel.Error, "msPKI-Cert-Template-OID"));
    }

    [Fact]
    public async Task A_template_with_a_malformed_OID_is_skipped_and_named_with_the_value_the_directory_holds()
    {
        Publish(CaName, Sddl.GrantingEnrollToAuthenticatedUsers(), TemplateName, "Other");
        Template(oid: " 1.3.6.x ");
        Template("Other");

        await RefreshAsync();

        AssertOnlyOtherCarried();
        Assert.Equal(
            ["The msPKI-Cert-Template-OID of Certificate Template AcmeWebServer is ' 1.3.6.x ', which is not an object identifier. It is skipped, since nothing it issued could be remembered by what identifies it."],
            Lines(LogLevel.Error, "msPKI-Cert-Template-OID"));
    }

    [Fact]
    public async Task A_template_with_an_OID_too_long_to_remember_is_skipped_and_named_with_it()
    {
        string oid = "1.3.6.1.4.1.311.21.8." + string.Join('.', Enumerable.Range(1, 60));
        Publish(CaName, Sddl.GrantingEnrollToAuthenticatedUsers(), TemplateName, "Other");
        Template(oid: oid);
        Template("Other");

        await RefreshAsync();

        AssertOnlyOtherCarried();
        Assert.Equal(
            [$"The msPKI-Cert-Template-OID of Certificate Template AcmeWebServer is '{oid}', which is not an object identifier. It is skipped, since nothing it issued could be remembered by what identifies it."],
            Lines(LogLevel.Error, "msPKI-Cert-Template-OID"));
    }

    /// <summary>
    /// A template naming an extended key usage that is not an object identifier, beside a
    /// well-formed one, by the same check as the template's own OID: skipped, as a template whose
    /// security descriptor cannot be read is, with the value in the Diagnostic Log, while the other
    /// template the Certification Authority publishes is served.
    /// </summary>
    private async Task AssertSkippedAndLoggedAsync(string usage)
    {
        Publish(CaName, Sddl.GrantingEnrollToAuthenticatedUsers(), TemplateName, "Other");
        Template(extendedKeyUsages: ["1.3.6.1.5.5.7.3.1", usage]);
        Template(name: "Other");

        await RefreshAsync();

        CertificateTemplate other = Assert.Single(Assert.Single(_catalog.CertificationAuthorities).CertificateTemplates);
        Assert.Equal("Other", other.Name);
        Assert.Null(Servability.TemplateDefectOf(other));
        Assert.Equal(
            [$"The pKIExtendedKeyUsage of Certificate Template AcmeWebServer holds '{usage}', which is not an object identifier. It is skipped, since no certificate could carry that extended key usage."],
            Lines(LogLevel.Error, "pKIExtendedKeyUsage"));
    }

    [Fact]
    public Task A_template_naming_an_extended_key_usage_with_a_trailing_dot_is_skipped_and_logged() => AssertSkippedAndLoggedAsync("1.3.6.1.5.5.7.3.");

    [Fact]
    public Task A_template_naming_an_extended_key_usage_of_one_arc_and_a_dot_is_skipped_and_logged() => AssertSkippedAndLoggedAsync("1.");

    [Fact]
    public Task A_template_naming_an_extended_key_usage_with_a_letter_in_an_arc_is_skipped_and_logged() => AssertSkippedAndLoggedAsync("1.3.6.1.5a5.7.3.2");

    [Fact]
    public Task A_template_naming_an_extended_key_usage_with_an_empty_arc_is_skipped_and_logged() => AssertSkippedAndLoggedAsync("1.3.6.1..7.3.1");

    [Fact]
    public Task A_template_naming_an_extended_key_usage_with_a_line_break_in_it_is_skipped_and_logged() => AssertSkippedAndLoggedAsync("1.3.6.1.\r\n5.5.7.3.1");

    [Fact]
    public Task A_template_naming_an_extended_key_usage_with_a_tab_in_it_is_skipped_and_logged() => AssertSkippedAndLoggedAsync("1.3.6.1.5.5.7.3.\t2");

    [Fact]
    public Task A_template_naming_an_extended_key_usage_in_full_width_digits_is_skipped_and_logged() => AssertSkippedAndLoggedAsync("\uFF11.\uFF12.\uFF13");

    [Fact]
    public Task A_template_naming_an_extended_key_usage_padded_with_spaces_is_skipped_and_logged() => AssertSkippedAndLoggedAsync(" 1.3.6.1.5.5.7.3.2 ");

    [Fact]
    public Task A_template_naming_an_extended_key_usage_that_is_empty_is_skipped_and_logged() => AssertSkippedAndLoggedAsync("");

    [Fact]
    public Task A_template_naming_an_extended_key_usage_of_a_single_arc_is_skipped_and_logged() => AssertSkippedAndLoggedAsync("1");

    [Fact]
    public Task A_template_naming_an_extended_key_usage_that_is_a_name_is_skipped_and_logged() => AssertSkippedAndLoggedAsync("Server Authentication");

    [Fact]
    public async Task A_template_naming_only_well_formed_extended_key_usages_is_still_served()
    {
        Publish(CaName, Sddl.GrantingEnrollToAuthenticatedUsers(), TemplateName);
        Template(extendedKeyUsages: ["1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2", "1.3.6.1.4.1.311.10.3.12", "2.23.140.1.1"]);

        await RefreshAsync();

        CertificateTemplate template = Assert.Single(Assert.Single(_catalog.CertificationAuthorities).CertificateTemplates);
        Assert.Equal(TemplateName, template.Name);
        Assert.Null(Servability.TemplateDefectOf(template));
        Assert.Empty(Lines(LogLevel.Error, "pKIExtendedKeyUsage"));
    }

    [Fact]
    public async Task A_template_naming_several_malformed_extended_key_usages_is_skipped_with_each_of_them_logged()
    {
        Publish(CaName, Sddl.GrantingEnrollToAuthenticatedUsers(), TemplateName, "Other");
        Template(extendedKeyUsages: ["1.3.6.1.5.5.7.3.1", "1.", "1.3.6.1.5.5.7.3.2", "1.3.6.1.5a5.7.3.2"]);
        Template(name: "Other");

        await RefreshAsync();

        Assert.Equal(["Other"], Assert.Single(_catalog.CertificationAuthorities).CertificateTemplates.Select(template => template.Name));
        Assert.Equal(
            [
                "The pKIExtendedKeyUsage of Certificate Template AcmeWebServer holds '1.', which is not an object identifier. It is skipped, since no certificate could carry that extended key usage.",
                "The pKIExtendedKeyUsage of Certificate Template AcmeWebServer holds '1.3.6.1.5a5.7.3.2', which is not an object identifier. It is skipped, since no certificate could carry that extended key usage.",
            ],
            Lines(LogLevel.Error, "pKIExtendedKeyUsage"));
    }

    [Theory]
    [InlineData("")]
    [InlineData("  ")]
    public async Task A_template_with_no_OID_is_skipped_and_named_as_carrying_none(string oid)
    {
        // A blank OID is an absent one, not quoted as a value that is not an object identifier.
        Publish(CaName, Sddl.GrantingEnrollToAuthenticatedUsers(), TemplateName, "Other");
        Template(oid: oid);
        Template("Other");

        await RefreshAsync();

        AssertOnlyOtherCarried();
        Assert.Equal(
            ["Certificate Template AcmeWebServer carries no msPKI-Cert-Template-OID. It is skipped, since nothing it issued could be remembered by what identifies it."],
            Lines(LogLevel.Error, "msPKI-Cert-Template-OID"));
    }

    [Fact]
    public async Task A_Certification_Authority_without_a_security_descriptor_is_named_as_not_letting_this_ACME_Server_request()
    {
        Publish(CaName, securityDescriptor: null);

        await RefreshAsync();

        Assert.Equal(
            ["Active Directory returned no security descriptor for Certification Authority CONTOSO-ISSUING-CA. It is judged as not letting this ACME Server request certificates rather than assumed to, so none of the Certificate Templates it publishes is served there."],
            Lines(LogLevel.Error, "security descriptor"));
    }

    [Fact]
    public async Task A_Certification_Authority_whose_security_descriptor_cannot_be_parsed_is_named_as_not_letting_this_ACME_Server_request()
    {
        Publish(CaName, [0x01, 0x02, 0x03]);

        await RefreshAsync();

        Assert.Equal(
            ["The security descriptor of Certification Authority CONTOSO-ISSUING-CA could not be parsed. It is judged as not letting this ACME Server request certificates rather than assumed to, so none of the Certificate Templates it publishes is served there."],
            Lines(LogLevel.Error, "security descriptor"));
    }

    [Fact]
    public async Task A_Certificate_Template_without_a_security_descriptor_is_named_as_skipped()
    {
        Publish(CaName, Sddl.GrantingEnrollToAuthenticatedUsers(), TemplateName);
        Template(withoutSecurityDescriptor: true);

        await RefreshAsync();

        Assert.Equal(
            ["Active Directory returned no security descriptor for Certificate Template AcmeWebServer. It is skipped rather than assumed enrollable."],
            Lines(LogLevel.Error, "security descriptor"));
    }

    [Fact]
    public async Task A_Certificate_Template_whose_security_descriptor_cannot_be_parsed_is_named_as_skipped()
    {
        Publish(CaName, Sddl.GrantingEnrollToAuthenticatedUsers(), TemplateName);
        Template(securityDescriptor: [0x01, 0x02, 0x03]);

        await RefreshAsync();

        Assert.Equal(
            ["The security descriptor of Certificate Template AcmeWebServer could not be parsed. It is skipped rather than assumed enrollable."],
            Lines(LogLevel.Error, "security descriptor"));
    }

    /// <summary>A descriptor granting Enroll to the Enrollment Identity, its DACL's revision byte set to 5.</summary>
    private static byte[] WithDaclRevision5()
    {
        byte[] descriptor = Sddl.GrantingEnrollTo(FakeEnrollmentIdentityToken.Sid);
        descriptor[BitConverter.ToInt32(descriptor, 16)] = 5;

        return descriptor;
    }

    [Fact]
    public async Task A_Certification_Authority_whose_security_descriptor_cannot_be_read_in_full_is_named_as_not_letting_this_ACME_Server_request()
    {
        Publish(CaName, WithDaclRevision5());

        await RefreshAsync();

        Assert.Equal(
            ["The security descriptor of Certification Authority CONTOSO-ISSUING-CA cannot be read in full: it holds a DACL of revision 5. It is judged as not letting this ACME Server request certificates rather than assumed to, so none of the Certificate Templates it publishes is served there."],
            Lines(LogLevel.Error, "security descriptor"));
    }

    [Fact]
    public async Task A_Certificate_Template_whose_security_descriptor_cannot_be_read_in_full_is_named_as_skipped()
    {
        Publish(CaName, Sddl.GrantingEnrollToAuthenticatedUsers(), TemplateName);
        Template(securityDescriptor: WithDaclRevision5());

        await RefreshAsync();

        Assert.Equal(
            ["The security descriptor of Certificate Template AcmeWebServer cannot be read in full: it holds a DACL of revision 5. It is skipped rather than assumed enrollable."],
            Lines(LogLevel.Error, "security descriptor"));
    }

    [Fact]
    public async Task A_template_whose_application_policies_attribute_cannot_be_read_is_skipped_and_named_and_one_whose_can_is_served()
    {
        // The property set's segments do not line up in threes, so nothing in it is trusted.
        Publish(CaName, Sddl.GrantingEnrollToAuthenticatedUsers(), TemplateName, "Other");
        Template(applicationPolicies: "msPKI-Asymmetric-Algorithm`PZPWSTR`");
        Template("Other");

        await RefreshAsync();

        AssertOnlyOtherCarried();
        Assert.Equal(
            ["The msPKI-RA-Application-Policies attribute of Certificate Template AcmeWebServer could not be read. It is skipped, since neither the key algorithm it issues for nor the policies a signature must carry are known, rather than matched against a guess."],
            Lines(LogLevel.Error, "msPKI-RA-Application-Policies"));
    }

    [Fact]
    public async Task A_template_whose_property_set_states_no_key_algorithm_is_skipped_and_named()
    {
        // The console states the algorithm in every property set it writes (ADR 0115).
        Publish(CaName, Sddl.GrantingEnrollToAuthenticatedUsers(), TemplateName, "Other");
        Template(applicationPolicies: "msPKI-Hash-Algorithm`PZPWSTR`SHA1`msPKI-Key-Usage`DWORD`16777215`");
        Template("Other");

        await RefreshAsync();

        AssertOnlyOtherCarried();
        Assert.Equal(
            ["The msPKI-RA-Application-Policies attribute of Certificate Template AcmeWebServer states no key algorithm. It is skipped, since no CSR could be matched to it."],
            Lines(LogLevel.Error, "msPKI-RA-Application-Policies"));
    }

    [Fact]
    public async Task A_Certification_Authority_entering_and_leaving_maintenance_mode_says_so_once_each_way()
    {
        // One arriving in maintenance says so at once; one arriving granting is the ordinary case
        // and says nothing; a refresh that changes nothing says nothing.
        Publish(CaName, Sddl.GrantingEnrollToAuthenticatedUsers());
        await RefreshAsync();

        Rewrite(CaName, Sddl.GrantingEnrollToNobody());
        Publish("FABRIKAM-CA", Sddl.GrantingEnrollToNobody());
        Publish("NORTHWIND-CA", Sddl.GrantingEnrollToAuthenticatedUsers());
        await RefreshAsync();
        await RefreshAsync();
        Rewrite(CaName, Sddl.GrantingEnrollToAuthenticatedUsers());
        await RefreshAsync();

        Assert.Equal(
            [
                (LogLevel.Warning, "Certification Authority CONTOSO-ISSUING-CA does not let this ACME Server request certificates: the Enroll permission (Request Certificates) on the Certification Authority itself is not granted to the Enrollment Identity, which is how a Certification Authority is put into maintenance mode. None of the Certificate Templates it publishes is served there until it is granted again."),
                (LogLevel.Warning, "Certification Authority FABRIKAM-CA does not let this ACME Server request certificates: the Enroll permission (Request Certificates) on the Certification Authority itself is not granted to the Enrollment Identity, which is how a Certification Authority is put into maintenance mode. None of the Certificate Templates it publishes is served there until it is granted again."),
                (LogLevel.Information, "Certification Authority CONTOSO-ISSUING-CA lets this ACME Server request certificates again."),
            ],
            _log.Entries.Where(entry => entry.Message.StartsWith("Certification Authority ", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task A_Certification_Authority_that_Refuses_while_its_directory_copy_grants_says_the_Certification_Authority_itself_does_not()
    {
        Publish(CaName, Sddl.GrantingEnrollToAuthenticatedUsers());
        await RefreshAsync();

        _answers.MarkRefused(CaName, _clock.GetUtcNow(), "Denied.");
        _answers.Record([CertificationAuthorityReachability.Reached(CaName, _clock.GetUtcNow(), [], loaded: null)], _clock.GetUtcNow());

        Assert.Equal(
            [
                "Certification Authority CONTOSO-ISSUING-CA refused to let this ACME Server request certificates when it was last asked, although the copy of its permissions in the directory grants the Enroll permission (Request Certificates): the Certification Authority itself does not. None of the Certificate Templates it publishes is served there until it answers otherwise.",
                "Certification Authority CONTOSO-ISSUING-CA lets this ACME Server request certificates again.",
            ],
            _log.Entries.Where(entry => entry.Message.StartsWith("Certification Authority ", StringComparison.Ordinal)).Select(entry => entry.Message));
    }

    [Theory]
    [InlineData("The server does not support the Who am I operation.", "The server does not support the Who am I operation.")]
    [InlineData(null, "no reason was given")]
    public async Task An_Enrollment_Identity_the_directory_cannot_name_is_an_error_saying_why(string? reason, string said)
    {
        _directory.EnrollmentIdentityUnresolved = reason;

        await RefreshAsync();

        Assert.Equal(
            [$"The directory could not say who this ACME Server is bound as: {said}. The Enroll permission on Certificate Templates is checked against the process token instead, which under the Application Pool Identity names the virtual account and not the machine account, so a template granting Enroll to the machine account or to a group it belongs to is not served until a refresh resolves the identity."],
            Lines(LogLevel.Error));
    }

    [Fact]
    public async Task A_certificate_store_that_cannot_be_read_is_an_error()
    {
        _directory.EnrollmentIdentity = new DirectoryPrincipal(@"CONTOSO\ACME01$", new System.Security.Principal.SecurityIdentifier("S-1-5-21-1-2-3-1105"), []);
        _requestAgentCertificates.ReadFailure = new InvalidOperationException("Keyset does not exist.");

        await RefreshAsync();

        Assert.Equal(
            ["The local machine's certificate store could not be read, so no Request Agent Certificate is available. Certificate Templates that require an authorized signature are not served until it can be read; every other Certificate Template is unaffected."],
            Lines(LogLevel.Error));
    }

    [Fact]
    public async Task An_outage_says_whether_a_view_is_still_served_and_how_old_it_is()
    {
        _directory.Failure = new InvalidOperationException("The LDAP server is unavailable.");
        await RefreshAsync();

        _directory.Failure = null;
        _directory.EnrollmentIdentityUnresolved = "Not asked.";
        await RefreshAsync();
        DateTimeOffset read = _clock.GetUtcNow();
        _clock.Advance(TimeSpan.FromMinutes(5));
        _directory.Failure = new InvalidOperationException("The LDAP server is unavailable.");
        await RefreshAsync();

        Assert.Equal(
            [
                "Active Directory could not be read and no view has been read yet. No Certificate Template can be served until it is.",
                $"Active Directory could not be read. Serving the last known good view, read at {read.ToString(System.Globalization.CultureInfo.InvariantCulture)} (00:05:00 ago).",
            ],
            Lines(LogLevel.Error, "Active Directory could not be read"));
    }
}
